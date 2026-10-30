package com.example.burpaes;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.example.burpaes.PayloadTransform.Location;

/** Exact selection-to-rule mapping for the decrypted History viewer. */
final class WorkflowSelection {
    enum Part { URI, HEADER, BODY }
    record Region(int start,int end,Part part,String header) {}
    record Rule(String source,String target,String selector,String regex,String sample) {}
    record View(String text,List<Region> regions,boolean response) {
        Rule select(int from,int to){
            if(from<0||to<=from||to>text.length())
                throw new IllegalArgumentException("テキストの値をドラッグして選択してください");
            for(Region r:regions){
                if(from<r.start()||to>r.end())continue;
                String context=text.substring(r.start(),r.end());
                String sample=text.substring(from,to);
                String expression=expression(context,from-r.start(),to-r.start());
                String source=switch(r.part()){
                    case URI -> "REQUEST_URI_REGEX";
                    case HEADER -> response?"RESPONSE_HEADER_REGEX":"REQUEST_HEADER_REGEX";
                    case BODY -> response?"RESPONSE_BODY_REGEX":"REQUEST_BODY_REGEX";
                };
                String target=switch(r.part()){
                    case URI -> "PATH_REGEX";
                    case HEADER -> "HEADER_REGEX";
                    case BODY -> "BODY_REGEX";
                };
                String selector=r.header()==null?"":r.header();
                return new Rule(source,target,selector,expression,sample);
            }
            throw new IllegalArgumentException("URL・ヘッダーの値・本文のいずれか1か所を選択してください");
        }
    }
    private WorkflowSelection(){}

    static View request(BridgeHttp.Request wire,BridgeConfig crypto){
        return request(wire,crypto,WorkflowTokenRules.AUTO);
    }
    static View request(BridgeHttp.Request wire,BridgeConfig crypto,String cryptoProfile){
        BridgeHttp.Request logical=wire;
        if(crypto!=null){
            BridgeRule rule=TokenOps.rule(wire,cryptoProfile,true,crypto);
            if(rule!=null&&rule.requestLocation!=Location.NONE){
                AesCodec codec=crypto.crypto(rule,true);
                String container=rule.requestLocation==Location.QUERY_PARAM?wire.query():wire.text();
                if(CryptoEnvelope.encryptedValueShape(container,rule.requestLocation,rule.requestField,codec))
                    logical=CryptoEnvelope.decryptedRequest(wire,rule,codec);
            }
        }
        StringBuilder output=new StringBuilder();List<Region> regions=new ArrayList<>();
        output.append(logical.method()).append(' ');
        int start=output.length();output.append(logical.path());
        regions.add(new Region(start,output.length(),Part.URI,null));
        output.append(" HTTP/1.1\n");
        appendHeaders(output,regions,logical.headers());
        output.append('\n');appendBody(output,regions,logical.body(),null);
        return new View(output.toString(),List.copyOf(regions),false);
    }

    static View response(BridgeHttp.Response wire,BridgeHttp.Request request,BridgeConfig crypto){
        return response(wire,request,crypto,WorkflowTokenRules.AUTO);
    }
    static View response(BridgeHttp.Response wire,BridgeHttp.Request request,BridgeConfig crypto,String cryptoProfile){
        if(wire==null)return new View("",List.of(),true);
        BridgeHttp.Response logical=wire;
        if(crypto!=null){
            BridgeRule rule=TokenOps.rule(request,cryptoProfile,false,crypto);
            if(rule!=null&&rule.responseLocation!=Location.NONE){
                AesCodec codec=crypto.crypto(rule,false);
                if(CryptoEnvelope.responseCiphertextShaped(wire,rule,codec))
                    logical=CryptoEnvelope.decryptedResponse(wire,rule,codec);
            }
        }
        StringBuilder output=new StringBuilder("HTTP/1.1 "+logical.status()+"\n");
        List<Region> regions=new ArrayList<>();
        appendHeaders(output,regions,logical.headers());
        output.append('\n');appendBody(output,regions,logical.body(),logical.header("Content-Encoding"));
        return new View(output.toString(),List.copyOf(regions),true);
    }

    private static void appendHeaders(StringBuilder target,List<Region> regions,List<BridgeHttp.Header> headers){
        for(BridgeHttp.Header header:headers){
            if(header.name().equalsIgnoreCase("Content-Length")||header.name().equalsIgnoreCase("Transfer-Encoding"))continue;
            target.append(header.name()).append(": ");
            int start=target.length();target.append(header.value());
            regions.add(new Region(start,target.length(),Part.HEADER,header.name()));
            target.append('\n');
        }
    }
    private static void appendBody(StringBuilder target,List<Region> regions,byte[] bytes,String encoding){
        String body;
        try{body=BridgeHttp.decode(BridgeHttp.uncompress(bytes,encoding));}
        catch(RuntimeException unreadable){target.append("[binary]");return;}
        if(body.length()>256_000){target.append("[body too large]");return;}
        int start=target.length();target.append(body);
        regions.add(new Region(start,target.length(),Part.BODY,null));
    }

    /** The selected sample must be the one and only group-1 match. */
    static String expression(String context,int start,int end){
        if(start<0||end>context.length()||start>=end)
            throw new IllegalArgumentException("値を選択してください");
        String original=context.substring(start,end);
        String candidate=jsonField(context,start,end);
        if(candidate!=null&&unique(candidate,context,original))return candidate;
        candidate=queryValue(context,start,end);
        if(candidate!=null&&unique(candidate,context,original))return candidate;
        // Keep just a short structural context. The selected sample is never embedded.
        for(int distance:new int[]{8,16,32,64,128}){
            String left=context.substring(Math.max(0,start-distance),start);
            String right=context.substring(end,Math.min(context.length(),end+distance));
            String regex=Pattern.quote(left)+"(?s:(.{"+(right.isEmpty()?"1":"0")+",8192}"+(right.isEmpty()?"":"?")+"))"
                +Pattern.quote(right)+(right.isEmpty()?"$":"");
            if(regex.length()<=512&&unique(regex,context,original))return regex;
        }
        throw new IllegalArgumentException("候補が重複しています。選択範囲を広げてください");
    }
    private static String jsonField(String context,int start,int end){
        Pattern quoted=Pattern.compile("\"((?:[^\"\\\\]|\\\\.){1,120})\"\\s*:\\s*\"");
        Matcher m=quoted.matcher(context);
        while(m.find()){
            int valueStart=m.end(),closing=closingQuote(context,valueStart);
            if(valueStart==start&&closing==end){
                String key=m.group(1);
                return Pattern.quote("\""+key+"\"")+"\\s*:\\s*\"([^\"\\r\\n]*)\"";
            }
        }
        Pattern bare=Pattern.compile("\"((?:[^\"\\\\]|\\\\.){1,120})\"\\s*:\\s*(?=[^\"\\s])");
        m=bare.matcher(context);
        while(m.find()){
            if(m.end()!=start)continue;
            int finish=start;
            while(finish<context.length()&&",}] \t\r\n".indexOf(context.charAt(finish))<0)finish++;
            if(end==finish)return Pattern.quote("\""+m.group(1)+"\"")+"\\s*:\\s*([^,}\\]\\s]+)";
        }
        return null;
    }
    private static int closingQuote(String text,int begin){
        boolean escaped=false;
        for(int i=begin;i<text.length();i++){
            char c=text.charAt(i);
            if(escaped){escaped=false;continue;}
            if(c=='\\'){escaped=true;continue;}
            if(c=='\"')return i;
        }
        return -1;
    }
    private static String queryValue(String context,int start,int end){
        int separator=Math.max(context.lastIndexOf('?',start-1),context.lastIndexOf('&',start-1));
        if(separator<0)return null;
        int equal=context.indexOf('=',separator);
        if(equal<0||equal>=start)return null;
        String key=context.substring(separator+1,equal);
        if(key.isEmpty()||key.indexOf('/')>=0)return null;
        int terminator=context.indexOf('&',start);
        if(terminator<0)terminator=context.length();
        if(start!=equal+1||end!=terminator)return null;
        return Pattern.quote(key+"=")+"([^&]*)";
    }
    static boolean unique(String regex,String text,String original){
        if(regex.length()>512)return false;
        Matcher matcher=Pattern.compile(regex).matcher(text);
        if(!matcher.find()||matcher.groupCount()<1||!original.equals(matcher.group(1)))return false;
        return !matcher.find();
    }
}
