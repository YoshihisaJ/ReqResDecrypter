package com.example.burpaes;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static com.example.burpaes.PayloadTransform.Location;
/** Strict direction, no plaintext/ciphertext inference. Each call has one declared representation. */
public final class CryptoEnvelope {
    private CryptoEnvelope(){}
    public static String selected(String input,Location loc,String field){
        return switch(loc){
            case RAW_BODY -> input;
            case JSON_FIELD -> {
                Object v=MiniJson.at(MiniJson.parse(input),field);
                if(!(v instanceof String s))throw new IllegalArgumentException("CB-ENVELOPE: 暗号化対象のJSON値は文字列ではありません");
                yield s;
            }
            case FORM_FIELD,QUERY_PARAM -> pairValue(input,field);
            case NONE -> throw new IllegalArgumentException("暗号化対象が設定されていません");
        };
    }
    public static String replace(String input,Location loc,String field,String cipher){
        return switch(loc){
            case RAW_BODY -> cipher;
            case JSON_FIELD -> MiniJson.stringify(MiniJson.set(MiniJson.parse(input),field,cipher));
            case FORM_FIELD,QUERY_PARAM -> replacePair(input,field,cipher);
            case NONE -> input;
        };
    }
    /** Handle a plaintext JSON object/array nested inside an otherwise JSON body.
     * Ciphertext-only decoding still requires an actual JSON string. */
    public static String selectedForOutgoing(String input,Location loc,String field){
        if(loc==Location.JSON_FIELD){
            Object value=MiniJson.at(MiniJson.parse(input),field);
            return value instanceof String v?v:MiniJson.stringify(value);
        }
        return selected(input,loc,field);
    }
    public static boolean encryptedValueShape(String input,Location loc,String field,AesCodec c){
        if(loc==Location.JSON_FIELD){
            Object value=MiniJson.at(MiniJson.parse(input),field);
            return value instanceof String s&&c.isCiphertextShaped(s);
        }
        return c.isCiphertextShaped(selected(input,loc,field));
    }
    public static String requestPlain(BridgeHttp.Request req,BridgeRule rule,AesCodec c){
        checkRequestEncoding(req);
        return c.decrypt(selected(rule.requestLocation==Location.QUERY_PARAM?req.query():req.text(),rule.requestLocation,rule.requestField));
    }
    public static BridgeHttp.Request encrypt(BridgeHttp.Request req,BridgeRule rule,AesCodec c,String plain){
        checkRequestEncoding(req);
        String encrypted=c.encrypt(plain);
        if(rule.requestLocation==Location.QUERY_PARAM)
            return req.withPath(req.pathOnly()+"?"+replace(req.query(),rule.requestLocation,rule.requestField,encrypted));
        return req.withText(replace(req.text(),rule.requestLocation,rule.requestField,encrypted)).framed();
    }
    public static BridgeHttp.Request decryptedRequest(BridgeHttp.Request req,BridgeRule rule,AesCodec c){
        String plain=requestPlain(req,rule,c);
        if(rule.requestLocation==Location.JSON_FIELD){
            Object decoded=MiniJson.looksLikeContainer(plain)?MiniJson.parse(plain):plain;
            return req.withText(MiniJson.stringify(MiniJson.set(MiniJson.parse(req.text()),rule.requestField,decoded))).framed();
        }
        if(rule.requestLocation==Location.QUERY_PARAM)
            return req.withPath(req.pathOnly()+"?"+replacePair(req.query(),rule.requestField,plain));
        return req.withText(replace(req.text(),rule.requestLocation,rule.requestField,plain)).framed();
    }
    static void checkRequestEncoding(BridgeHttp.Request req){
        if(req.header("Content-Encoding")!=null&&!req.header("Content-Encoding").equalsIgnoreCase("identity"))
            throw new IllegalArgumentException("CB-COMPRESS: 圧縮リクエストの編集は未対応です");
    }
    public static void verifyWireShape(BridgeHttp.Request req,BridgeRule r,AesCodec c){
        checkRequestEncoding(req);
        String value=selected(r.requestLocation==Location.QUERY_PARAM?req.query():req.text(),r.requestLocation,r.requestField);
        if(!c.isCiphertextShaped(value))throw new IllegalArgumentException("CB-WIRE: 対象フィールドが指定の暗号文形式ではありません。平文は復号タブから編集してください");
    }
    /** Only attempt response decryption when the configured ciphertext is present.
     * A plaintext response to a Scanner probe is not a crypto failure. */
    public static boolean responseCiphertextShaped(BridgeHttp.Response res,BridgeRule r,AesCodec c){
        if(r.responseLocation==Location.NONE||res.body().length==0)return false;
        try{
            String outer=BridgeHttp.decode(BridgeHttp.uncompress(res.body(),res.header("Content-Encoding")));
            return encryptedValueShape(outer,r.responseLocation,r.responseField,c);
        }catch(IllegalArgumentException e){return false;}
    }
    public static BridgeHttp.Response decryptedResponse(BridgeHttp.Response res,BridgeRule r,AesCodec c){
        String outer=BridgeHttp.decode(BridgeHttp.uncompress(res.body(),res.header("Content-Encoding")));
        String plain=c.decrypt(selected(outer,r.responseLocation,r.responseField));
        String body,contentType;
        if(r.responseLocation==Location.RAW_BODY){
            body=plain;String trim=plain.stripLeading().toLowerCase(Locale.ROOT);
            contentType=MiniJson.looksLikeContainer(plain)?"application/json":trim.startsWith("<html")||trim.startsWith("<!doctype html")?"text/html":trim.startsWith("<?xml")?"application/xml":"text/plain";
        } else if(r.responseLocation==Location.JSON_FIELD){
            Object value=MiniJson.looksLikeContainer(plain)?MiniJson.parse(plain):plain;
            body=MiniJson.stringify(MiniJson.set(MiniJson.parse(outer),r.responseField,value));contentType="application/json";
        } else {body=replacePair(outer,r.responseField,plain);contentType="application/x-www-form-urlencoded";}
        BridgeHttp.Response out=res.withText(body).withHeader("Content-Type",contentType+"; charset=utf-8")
            .withHeader("Content-Encoding",null).withHeader("Transfer-Encoding",null)
            .withHeader("Content-Length",Integer.toString(BridgeHttp.utf8(body).length));
        // These describe the original encrypted representation, not the virtual plaintext.
        for(String h:List.of("Content-MD5","Digest","Content-Digest","ETag"))out=out.withHeader(h,null);
        return out;
    }
    public static String pairValue(String input,String field){
        String value=null;int count=0;
        for(String p:input.split("&",-1)){int eq=p.indexOf('=');String n=eq<0?p:p.substring(0,eq);
            if(URLDecoder.decode(n,StandardCharsets.UTF_8).equals(field)){count++;if(eq<0)throw new IllegalArgumentException("CB-PARAM: 対象パラメータに値がありません");value=URLDecoder.decode(p.substring(eq+1),StandardCharsets.UTF_8);}}
        if(count!=1)throw new IllegalArgumentException(count==0?"CB-PARAM: 対象パラメータがありません":"CB-PARAM: 対象パラメータが重複しています（送信停止）");
        return value;
    }
    public static String replacePair(String input,String field,String value){
        return replacePairEncoded(input,field,URLEncoder.encode(value,StandardCharsets.UTF_8));
    }
    /** Insert an already percent-encoded value without encoding '%' a second time. */
    public static String replacePairEncoded(String input,String field,String encodedValue){
        pairValue(input,field);String[] parts=input.split("&",-1);
        for(int i=0;i<parts.length;i++){int eq=parts[i].indexOf('=');
            if(eq>=0&&URLDecoder.decode(parts[i].substring(0,eq),StandardCharsets.UTF_8).equals(field))
                parts[i]=parts[i].substring(0,eq+1)+encodedValue;}
        return String.join("&",parts);
    }
    /** UTF-8 byte offset to a parameter value within the raw query/form body. */
    public static int pairValueByteOffset(String input,String field){
        pairValue(input,field);
        int offset=0;
        for(String part:input.split("&",-1)){
            int eq=part.indexOf('=');
            if(eq>=0&&URLDecoder.decode(part.substring(0,eq),StandardCharsets.UTF_8).equals(field))
                return BridgeHttp.utf8(input.substring(0,offset+eq+1)).length;
            offset+=part.length()+1;
        }
        throw new IllegalArgumentException("CB-PARAM: 対象パラメータがありません");
    }
    /** Check that an Intruder attack has not injected, dropped, or renamed outer HTTP parameters. */
    public static void checkPairLayout(String original,String current,String field){
        pairValue(original,field);pairValue(current,field);
        String[] before=original.split("&",-1),after=current.split("&",-1);
        if(before.length!=after.length)throw new IllegalArgumentException("CB-INTRUDER: パラメータ数が変更されました。URLエンコードを有効にしてください");
        for(int i=0;i<before.length;i++){
            String a=before[i],b=after[i];int ai=a.indexOf('='),bi=b.indexOf('=');
            if(ai!=bi&& (ai<0||bi<0))throw new IllegalArgumentException("CB-INTRUDER: パラメータ形式が変更されました");
            String an=URLDecoder.decode(ai<0?a:a.substring(0,ai),StandardCharsets.UTF_8);
            String bn=URLDecoder.decode(bi<0?b:b.substring(0,bi),StandardCharsets.UTF_8);
            if(!an.equals(bn))throw new IllegalArgumentException("CB-INTRUDER: 外側のパラメータ名が変更されました");
        }
        String[] parts=current.split("&",-1);
        for(String part:parts){int eq=part.indexOf('=');
            if(eq>=0&&URLDecoder.decode(part.substring(0,eq),StandardCharsets.UTF_8).equals(field)){
                String raw=part.substring(eq+1);
                if(raw.indexOf('+')>=0||raw.indexOf('#')>=0||raw.indexOf(' ')>=0||raw.indexOf('\r')>=0||raw.indexOf('\n')>=0)
                    throw new IllegalArgumentException("CB-INTRUDER: URL未エンコード文字を検出しました。IntruderのペイロードURLエンコードを有効にしてください");
            }
        }
    }
}
