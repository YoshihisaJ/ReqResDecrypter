package com.example.burpaes;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Stateless per-profile symmetric crypto. Encoded text is always ASCII on the wire. */
public final class AesCodec {
    public enum Format { UTF8, HEX, BASE64 }
    public enum Encoding { BASE64, BASE64URL, HEX, HEX_DOT, HEX_IV_DOT_CIPHER, HEX_CIPHER_DOT_IV }
    public enum Algorithm {
        AES_CBC_PKCS7("AES/CBC/PKCS7Padding", "AES/CBC/PKCS5Padding", "AES", 16, 16, true),
        AES_CBC_PKCS5("AES/CBC/PKCS5Padding", "AES/CBC/PKCS5Padding", "AES", 16, 16, true),
        AES_CBC_NOPADDING("AES/CBC/NoPadding", "AES/CBC/NoPadding", "AES", 16, 16, true),
        AES_ECB_PKCS7("AES/ECB/PKCS7Padding", "AES/ECB/PKCS5Padding", "AES", 16, 0, true),
        AES_ECB_PKCS5("AES/ECB/PKCS5Padding", "AES/ECB/PKCS5Padding", "AES", 16, 0, true),
        AES_ECB_NOPADDING("AES/ECB/NoPadding", "AES/ECB/NoPadding", "AES", 16, 0, true),
        AES_CTR_NOPADDING("AES/CTR/NoPadding", "AES/CTR/NoPadding", "AES", 16, 16, false),
        AES_CFB_NOPADDING("AES/CFB/NoPadding", "AES/CFB/NoPadding", "AES", 16, 16, false),
        AES_GCM_NOPADDING("AES/GCM/NoPadding", "AES/GCM/NoPadding", "AES", 16, 12, false),
        TRIPLEDES_CBC_PKCS7("DESede/CBC/PKCS5Padding", "DESede/CBC/PKCS5Padding", "DESede", 8, 8, true);
        final String displayName, transformation, keyAlgorithm;
        final int blockSize, ivSize;
        final boolean blocks;
        Algorithm(String displayName, String transformation, String keyAlgorithm, int blockSize, int ivSize, boolean blocks) {
            this.displayName=displayName; this.transformation=transformation; this.keyAlgorithm=keyAlgorithm;
            this.blockSize=blockSize; this.ivSize=ivSize; this.blocks=blocks;
        }
        @Override public String toString() { return displayName; }
    }
    public static final String[] CHARSETS = {
        "UTF-8", "windows-31j", "Shift_JIS", "EUC-JP", "ISO-2022-JP",
        "UTF-16", "UTF-16LE", "UTF-16BE", "ISO-8859-1", "US-ASCII",
        "windows-1252", "GB18030", "Big5"
    };
    private final byte[] key, iv;
    private final Encoding encoding;
    private final Algorithm algorithm;
    private final Charset charset;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of().withUpperCase();

    /** Legacy default for old v0.2 tests. */
    public AesCodec(String key, Format keyFormat, String iv, Format ivFormat, Encoding encoding) {
        this(Algorithm.AES_CBC_PKCS7,key,keyFormat,iv,ivFormat,encoding,"UTF-8");
    }
    public AesCodec(Algorithm algorithm, String keyText, Format keyFormat, String ivText,
                    Format ivFormat, Encoding encoding, String plainCharset) {
        if (encoding==null || algorithm==null || keyFormat==null || ivFormat==null)
            throw new IllegalArgumentException("暗号方式・形式を選択してください");
        this.algorithm=algorithm;
        this.encoding=encoding;
        this.charset=Charset.forName(plainCharset);
        key=decodeKeyMaterial(keyText,keyFormat,"鍵");
        iv=algorithm.ivSize==0 ? new byte[0] : (algorithm==Algorithm.AES_GCM_NOPADDING && (ivText==null || ivText.isBlank())
            ? new byte[12] : decodeKeyMaterial(ivText,ivFormat,"IV"));
        if (algorithm.keyAlgorithm.equals("AES") && key.length!=16 && key.length!=24 && key.length!=32)
            throw new IllegalArgumentException("AES鍵は16 / 24 / 32バイトが必要です（現在"+key.length+"バイト）");
        if (algorithm.keyAlgorithm.equals("DESede") && key.length!=16 && key.length!=24)
            throw new IllegalArgumentException("3DES鍵は16 / 24バイトが必要です");
        if (iv.length!=algorithm.ivSize) throw new IllegalArgumentException(algorithm+" のIVは"+algorithm.ivSize+"バイトが必要です（現在"+iv.length+"）");
        if (algorithm.ivSize==0 && (encoding==Encoding.HEX_IV_DOT_CIPHER || encoding==Encoding.HEX_CIPHER_DOT_IV))
            throw new IllegalArgumentException("ECB方式にはIV付き暗号文形式を使用できません");
        if (algorithm==Algorithm.AES_GCM_NOPADDING && encoding!=Encoding.HEX_IV_DOT_CIPHER && encoding!=Encoding.HEX_CIPHER_DOT_IV)
            throw new IllegalArgumentException("GCMは毎回異なるIVが必須です。IV付き暗号文形式を選んでください（タグは暗号文末尾16バイト）");
        if (!algorithm.blocks && encoding==Encoding.HEX_DOT)
            throw new IllegalArgumentException("CTR/CFB/GCMではHEX_DOTは使えません。HEXまたはIV付き形式を選択してください");
    }

    /** Same key, IV, algorithm, wire encoding and charset: two codecs that encrypt identically. */
    boolean sameCrypto(AesCodec other){
        return other!=null&&algorithm==other.algorithm&&encoding==other.encoding
            &&charset.equals(other.charset)&&Arrays.equals(key,other.key)&&Arrays.equals(iv,other.iv);
    }

    private static byte[] decodeKeyMaterial(String s,Format fmt,String label) {
        if(s==null||s.isEmpty())throw new IllegalArgumentException(label+"が未設定です");
        try {
            return switch(fmt) {
                case UTF8 -> s.getBytes(StandardCharsets.UTF_8);
                case HEX -> HexFormat.of().parseHex(s.replaceAll("\\s+",""));
                case BASE64 -> Base64.getDecoder().decode(s.replaceAll("\\s+",""));
            };
        } catch (RuntimeException e) {throw new IllegalArgumentException(label+"の入力形式が不正です（値は表示しません）",e);}
    }
    private byte[] strictEncode(String value) {
        try { ByteBuffer buffer=charset.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(value));
            byte[] data=new byte[buffer.remaining()]; buffer.get(data); return data;
        } catch(CharacterCodingException e){throw new IllegalArgumentException("文字コード"+charset.name()+"で表現できない文字があります",e);}
    }
    private String strictDecode(byte[] data) {
        try {return charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(data)).toString();
        } catch (CharacterCodingException e){throw new IllegalArgumentException("復号後バイト列を"+charset.name()+"として読めません。文字コードを変更してください",e);}
    }

    public String encrypt(String plaintext) {
        if(plaintext==null||plaintext.length()>2_000_000)throw new IllegalArgumentException("平文は200万文字以内にしてください");
        try {
            byte[] localIv=iv;
            if(algorithm==Algorithm.AES_GCM_NOPADDING) {
                localIv=new byte[12];RANDOM.nextBytes(localIv);
            }
            byte[] cipher=crypt(Cipher.ENCRYPT_MODE,strictEncode(plaintext),localIv);
            String result=encode(cipher,localIv);
            if(result.length()>2_000_000)throw new IllegalArgumentException("生成した暗号文が200万文字を超えます。入力を短くしてください");
            return result;
        }catch(GeneralSecurityException e){throw new IllegalArgumentException("暗号化失敗（暗号方式・パディング・鍵を確認）: "+e.getMessage(),e);}
    }
    public String decrypt(String ciphertext) {
        ParsedCipher parsed=parseCiphertext(ciphertext);
        if((algorithm.transformation.endsWith("PKCS5Padding") && parsed.data.length==0) || (algorithm.blocks && parsed.data.length%algorithm.blockSize!=0))
            throw new IllegalArgumentException("暗号文長が暗号方式のブロック境界に合いません（"+algorithm+"）");
        if(algorithm==Algorithm.AES_GCM_NOPADDING && parsed.data.length<16)
            throw new IllegalArgumentException("GCM認証タグ（16バイト）が不足しています");
        try{return strictDecode(crypt(Cipher.DECRYPT_MODE,parsed.data,parsed.iv));}
        catch(GeneralSecurityException e){throw new IllegalArgumentException("復号失敗: 鍵・IV・方式・認証タグ・パディングを確認してください: "+e.getMessage(),e);}
    }
    public boolean isCiphertextShaped(String candidate) {
        if(candidate==null)return false;
        try{ParsedCipher parsed=parseCiphertext(candidate);
            return (!algorithm.transformation.endsWith("PKCS5Padding") || parsed.data.length>0) && (!algorithm.blocks || parsed.data.length%algorithm.blockSize==0)
                && (algorithm!=Algorithm.AES_GCM_NOPADDING || parsed.data.length>=16);
        }catch(RuntimeException e){return false;}
    }
    private byte[] crypt(int mode,byte[] data,byte[] localIv)throws GeneralSecurityException{
        Cipher cipher=Cipher.getInstance(algorithm.transformation);
        byte[] keyBytes=key;
        if(algorithm.keyAlgorithm.equals("DESede")&&key.length==16){
            keyBytes=Arrays.copyOf(key,24);System.arraycopy(key,0,keyBytes,16,8);
        }
        SecretKeySpec secret=new SecretKeySpec(keyBytes,algorithm.keyAlgorithm);
        if(algorithm==Algorithm.AES_GCM_NOPADDING) cipher.init(mode,secret,new GCMParameterSpec(128,localIv));
        else if(algorithm.ivSize==0) cipher.init(mode,secret);
        else cipher.init(mode,secret,new IvParameterSpec(localIv));
        return cipher.doFinal(data);
    }
    private String encode(byte[] cipher,byte[] usedIv){
        return switch(encoding){
            case BASE64->Base64.getEncoder().encodeToString(cipher);
            case BASE64URL->Base64.getUrlEncoder().withoutPadding().encodeToString(cipher);
            case HEX->HEX.formatHex(cipher);
            case HEX_DOT->dotted(cipher,algorithm.blockSize);
            case HEX_IV_DOT_CIPHER->HEX.formatHex(usedIv)+"."+HEX.formatHex(cipher);
            case HEX_CIPHER_DOT_IV->HEX.formatHex(cipher)+"."+HEX.formatHex(usedIv);
        };
    }
    private record ParsedCipher(byte[] data,byte[] iv) {}
    private ParsedCipher parseCiphertext(String ciphertext) {
        if(ciphertext==null)throw new IllegalArgumentException("暗号文が未入力です");
        if(ciphertext.length()>2_000_000) throw new IllegalArgumentException("暗号文は200万文字以内にしてください");
        String s=ciphertext.replaceAll("\\s+","");
        try{return switch(encoding){
            case BASE64->new ParsedCipher(Base64.getDecoder().decode(s),iv);
            case BASE64URL->new ParsedCipher(Base64.getUrlDecoder().decode(s),iv);
            case HEX->new ParsedCipher(HexFormat.of().parseHex(s),iv);
            case HEX_DOT->new ParsedCipher(parseDotted(s,algorithm.blockSize),iv);
            case HEX_IV_DOT_CIPHER->parseIvCipher(s,true);
            case HEX_CIPHER_DOT_IV->parseIvCipher(s,false);
        };}catch(RuntimeException e){
            if(encoding==Encoding.BASE64 && s.length()>33 && s.charAt(32)=='.' && isHex(s.substring(0,32)))
                throw new IllegalArgumentException("Base64ではなくHEX_DOTやHEX_IV_DOT_CIPHER形式の可能性があります",e);
            throw new IllegalArgumentException("暗号文形式"+encoding+"を読み取れません。区切り・桁数・文字を確認してください",e);
        }
    }
    private ParsedCipher parseIvCipher(String s,boolean ivFirst){
        int p=ivFirst?s.indexOf('.'):s.lastIndexOf('.');
        if(p<0)throw new IllegalArgumentException("IVと暗号文を区切る . がありません");
        String ivPart=ivFirst?s.substring(0,p):s.substring(p+1);
        String payload=ivFirst?s.substring(p+1):s.substring(0,p);
        if(ivPart.length()!=algorithm.ivSize*2 || !isHex(ivPart))
            throw new IllegalArgumentException("暗号文内IVは"+(algorithm.ivSize*2)+"桁HEXで指定してください");
        if(!payload.isEmpty())for(String part:payload.split("\\.",-1))
            if(part.isEmpty()||part.length()%2!=0||!isHex(part))throw new IllegalArgumentException("暗号文本体が偶数桁HEXではありません");
        return new ParsedCipher(HexFormat.of().parseHex(payload.replace(".","")),HexFormat.of().parseHex(ivPart));
    }
    private static boolean isHex(String text){
        for(int i=0;i<text.length();i++){char c=text.charAt(i);if(!(c>='0'&&c<='9'||c>='A'&&c<='F'||c>='a'&&c<='f'))return false;}
        return true;
    }
    private static String dotted(byte[] data,int block) {
        if(data.length%block!=0)throw new IllegalArgumentException("HEX_DOTはブロック単位の暗号文が必要です");
        StringBuilder out=new StringBuilder();
        for(int i=0;i<data.length;i+=block){if(i>0)out.append('.');out.append(HEX.formatHex(data,i,i+block));}
        return out.toString();
    }
    private static byte[] parseDotted(String s,int block){
        if(s.isEmpty()) return new byte[0];
        String[] sections=s.split("\\.",-1);
        byte[] data=new byte[sections.length*block];
        for(int i=0;i<sections.length;i++){
            if(sections[i].length()!=block*2||!isHex(sections[i])) throw new IllegalArgumentException("HEX_DOTの各ブロックは"+(block*2)+"桁が必要です");
            System.arraycopy(HexFormat.of().parseHex(sections[i]),0,data,i*block,block);
        }
        return data;
    }
}
