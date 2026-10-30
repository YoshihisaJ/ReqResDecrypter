package com.example.burpaes;

import java.nio.*;
import java.nio.charset.*;
import java.util.*;
import java.util.zip.*;
import java.io.*;

/** Byte-accurate transport model. Burp String overloads are deliberately not used. */
public final class BridgeHttp {
    private BridgeHttp() {}
    public static final int MAX_BODY = 2_000_000;
    public record Header(String name,String value) {
        // Scanner may deliberately insert CR/LF into header values. Preserve the
        // original header bytes until the sending tool is known. Non-Scanner
        // requests are still rejected by BridgeEngine before a wire send.
        public Header { Objects.requireNonNull(name); Objects.requireNonNull(value); }
        public boolean hasLineBreak(){return name.indexOf('\r')>=0||name.indexOf('\n')>=0||value.indexOf('\r')>=0||value.indexOf('\n')>=0;}
    }
    public record Request(String host,int port,boolean secure,String method,String path,List<Header> headers,byte[] body) {
        public Request { headers=List.copyOf(headers); body=body.clone(); }
        @Override public byte[] body(){return body.clone();}
        public int bodySize(){return body.length;}
        public String pathOnly(){int p=path.indexOf('?');return p<0?path:path.substring(0,p);}
        public String query(){int p=path.indexOf('?');return p<0?"":path.substring(p+1);}
        public String url(){return (secure?"https://":"http://")+host+":"+port+path;}
        public String header(String name){return get(headers,name);}
        public long headerCount(String name){return headers.stream().filter(h->h.name.equalsIgnoreCase(name)).count();}
        public Request withBody(byte[] b){return new Request(host,port,secure,method,path,headers,b);}
        public Request withText(String s){return withBody(utf8(s));}
        public Request withPath(String p){return new Request(host,port,secure,method,p,headers,body);}
        public Request withHeader(String n,String v){return new Request(host,port,secure,method,path,set(headers,n,v),body);}
        public Request without(String n){return withHeader(n,null);}
        public String text(){return decode(body);}
        public String display(){return method+" "+path+" HTTP/1.1\r\n"+head(headers)+"\r\n"+view(body);}
        public Request framed(){return without("Transfer-Encoding").withHeader("Content-Length",Integer.toString(body.length));}
        public byte[] bytes(){Request r=framed();return concat((method+" "+path+" HTTP/1.1\r\n"+head(r.headers)+"\r\n").getBytes(StandardCharsets.ISO_8859_1),body);}
    }
    public record Response(int status,List<Header> headers,byte[] body) {
        public Response {headers=List.copyOf(headers);body=body.clone();}
        @Override public byte[] body(){return body.clone();}
        public String header(String n){return get(headers,n);}
        public Response withText(String s){return new Response(status,headers,utf8(s));}
        public Response withHeader(String n,String v){return new Response(status,set(headers,n,v),body);}
        public String text(){return decode(body);}
        public String display(){return "HTTP/1.1 "+status+"\r\n"+head(headers)+"\r\n"+view(body);}
    }
    static List<Header> set(List<Header> headers,String name,String value){
        List<Header> out=new ArrayList<>();boolean done=false;
        for(Header h:headers){if(h.name.equalsIgnoreCase(name)){if(!done&&value!=null)out.add(new Header(name,value));done=true;}else out.add(h);}
        if(!done&&value!=null)out.add(new Header(name,value));return out;
    }
    static String get(List<Header> hs,String n){return hs.stream().filter(h->h.name.equalsIgnoreCase(n)).map(Header::value).findFirst().orElse(null);}
    static String head(List<Header> hs){StringBuilder b=new StringBuilder();for(Header h:hs)b.append(h.name).append(": ").append(h.value).append("\r\n");return b.toString();}
    static byte[] concat(byte[] a,byte[] b){byte[] out=Arrays.copyOf(a,a.length+b.length);System.arraycopy(b,0,out,a.length,b.length);return out;}
    public static byte[] utf8(String s){
        if(s.length()>MAX_BODY)throw new IllegalArgumentException("CB-SIZE: 平文が200万文字を超えました");
        try {ByteBuffer b=StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).encode(CharBuffer.wrap(s));
            byte[] a=new byte[b.remaining()];b.get(a);return a;
        }catch(CharacterCodingException e){throw new IllegalArgumentException("CB-UTF8: 不正なUnicode文字列です");}
    }
    public static String decode(byte[] bytes){
        if(bytes.length>MAX_BODY)throw new IllegalArgumentException("CB-SIZE: 本文が200万バイトを超えました");
        try{return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();}
        catch(CharacterCodingException e){throw new IllegalArgumentException("CB-UTF8: HTTP外側の本文はUTF-8ではありません。暗号化前の文字コード設定とは別です");}
    }
    static String view(byte[] bytes){try{return decode(bytes);}catch(RuntimeException e){return "[非UTF-8または表示上限超過のバイナリ: "+bytes.length+" bytes]";}}
    public static byte[] compress(byte[] bytes,String encoding){
        if(encoding==null||encoding.isBlank()||encoding.equalsIgnoreCase("identity"))return bytes;
        if(bytes.length>MAX_BODY)throw new IllegalArgumentException("CB-SIZE: 圧縮前の本文が大きすぎます");
        try(ByteArrayOutputStream out=new ByteArrayOutputStream()){
            switch(encoding.trim().toLowerCase(Locale.ROOT)){
                case "gzip" -> {try(GZIPOutputStream z=new GZIPOutputStream(out)){z.write(bytes);}}
                case "deflate" -> {try(DeflaterOutputStream z=new DeflaterOutputStream(out)){z.write(bytes);}}
                default -> throw new IllegalArgumentException("CB-COMPRESS: 未対応のContent-Encodingです");
            }
            byte[] compressed=out.toByteArray();
            if(compressed.length>MAX_BODY)throw new IllegalArgumentException("CB-SIZE: 圧縮結果が大きすぎます");
            return compressed;
        }catch(IOException ex){throw new IllegalArgumentException("CB-COMPRESS: 再圧縮できません",ex);}
    }
    public static byte[] uncompress(byte[] bytes,String encoding){
        if(encoding==null||encoding.isBlank()||encoding.equalsIgnoreCase("identity"))return bytes;
        try(InputStream in=switch(encoding.trim().toLowerCase(Locale.ROOT)){
            case "gzip" -> new GZIPInputStream(new ByteArrayInputStream(bytes));
            case "deflate" -> new InflaterInputStream(new ByteArrayInputStream(bytes));
            default -> throw new IllegalArgumentException("CB-COMPRESS: 未対応のContent-Encodingです（gzip / deflateのみ）");
        }){byte[] data=in.readNBytes(MAX_BODY+1);if(data.length>MAX_BODY)throw new IllegalArgumentException("CB-SIZE: 展開後の本文が200万バイトを超えました");return data;}
        catch(IOException e){throw new IllegalArgumentException("CB-COMPRESS: 圧縮本文を展開できません");}
    }
}
