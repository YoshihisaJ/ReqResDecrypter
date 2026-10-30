package com.example.burpaes;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.example.burpaes.PayloadTransform.Location;

/** Stateless Take / Update on one HTTP message. An encrypted envelope is decrypted with the chosen
 * profile, only the token text changes, and only that envelope is encrypted again. */
final class TokenOps {
    /** How the captured text is escaped where it was found. */
    enum Kind { RAW, JSON_STRING, URL }
    record Value(String raw,Kind kind){}
    private TokenOps(){}

    /** The API rule for this message with the chosen profile. null: the message is plaintext. */
    static BridgeRule rule(BridgeHttp.Request request,String profile,boolean forRequest,BridgeConfig cfg){
        if(cfg==null||profile.equals(WorkflowTokenRules.NONE))return null;
        BridgeRule api=cfg.matching(request);
        if(api==null)return null;
        if(forRequest?api.requestLocation==Location.NONE:api.responseLocation==Location.NONE)return null;
        if(profile.equals(WorkflowTokenRules.AUTO))return api;
        if(!cfg.profiles().containsKey(profile))throw new IllegalArgumentException("暗号プロファイルがありません: "+profile);
        return new BridgeRule(true,api.host,api.scheme,api.port,api.method,api.pathExpression,
            api.requestLocation,api.requestField,api.responseLocation,api.responseField,
            forRequest?profile:api.requestProfile,forRequest?api.responseProfile:profile);
    }

    static BridgeHttp.Request logicalRequest(BridgeHttp.Request wire,BridgeRule rule,BridgeConfig cfg){
        if(rule==null||rule.requestLocation==Location.NONE)return wire;
        AesCodec codec=cfg.crypto(rule,true);
        if(!requestEnvelope(wire,rule,codec))return wire;
        return CryptoEnvelope.decryptedRequest(wire,rule,codec);
    }
    /** Plaintext and error responses are returned as they are; only the configured ciphertext is decrypted. */
    static BridgeHttp.Response logicalResponse(BridgeHttp.Response wire,BridgeRule rule,BridgeConfig cfg){
        if(wire==null||rule==null||rule.responseLocation==Location.NONE)return wire;
        AesCodec codec=cfg.crypto(rule,false);
        if(!CryptoEnvelope.responseCiphertextShaped(wire,rule,codec))return wire;
        return CryptoEnvelope.decryptedResponse(wire,rule,codec);
    }
    private static boolean requestEnvelope(BridgeHttp.Request wire,BridgeRule rule,AesCodec codec){
        try{
            String outer=rule.requestLocation==Location.QUERY_PARAM?wire.query():wire.text();
            return CryptoEnvelope.encryptedValueShape(outer,rule.requestLocation,rule.requestField,codec);
        }catch(IllegalArgumentException notEnvelope){return false;}
    }

    static Value take(BridgeHttp.Request request,BridgeHttp.Response response,WorkflowTokenRules.Scope scope,
                      String decryptProfile,BridgeConfig cfg){
        String source=scope.source();
        if(source.startsWith("RESPONSE_")){
            if(response==null)throw new IllegalArgumentException("レスポンスがありません");
            if(response.status()>=400)throw new IllegalArgumentException("HTTP "+response.status()+" のため取得しません");
            BridgeHttp.Response logical=logicalResponse(response,rule(request,decryptProfile,false,cfg),cfg);
            if(source.equals("RESPONSE_HEADER_REGEX"))
                return found(uniqueHeader(logical.headers(),scope.selector()),scope,
                    scope.selector().equalsIgnoreCase("Location")?Kind.URL:Kind.RAW);
            String body=BridgeHttp.decode(BridgeHttp.uncompress(logical.body(),logical.header("Content-Encoding")));
            return foundInBody(body,scope,logical.header("Content-Type"));
        }
        BridgeHttp.Request logical=logicalRequest(request,rule(request,decryptProfile,true,cfg),cfg);
        return switch(source){
            case "REQUEST_URI_REGEX" -> found(logical.path(),scope,Kind.URL);
            case "REQUEST_HEADER_REGEX" -> found(uniqueHeader(logical.headers(),scope.selector()),scope,Kind.RAW);
            default -> foundInBody(logical.text(),scope,logical.header("Content-Type"));
        };
    }
    private static Value found(String text,WorkflowTokenRules.Scope scope,Kind kind){
        int[] at=locate(text,scope);
        if(at==null)throw new IllegalArgumentException("Tokenが見つかりません");
        String raw=text.substring(at[0],at[1]);
        if(raw.isEmpty())throw new IllegalArgumentException("Tokenが空です");
        return new Value(raw,kind);
    }
    private static Value foundInBody(String body,WorkflowTokenRules.Scope scope,String contentType){
        int[] at=locate(body,scope);
        if(at==null)throw new IllegalArgumentException("Tokenが見つかりません");
        String raw=body.substring(at[0],at[1]);
        if(raw.isEmpty())throw new IllegalArgumentException("Tokenが空です");
        return new Value(raw,bodyKind(body,at[0],at[1],contentType));
    }

    /** Writes the value into the request. Returns the same object when a Scanner payload owns the field. */
    static BridgeHttp.Request update(BridgeHttp.Request wire,WorkflowTokenRules.Scope scope,Value value,
                                     String encryptProfile,BridgeConfig cfg,BridgeHttp.Request baseline){
        BridgeRule rule=rule(wire,encryptProfile,true,cfg);
        return switch(scope.target()){
            case "HEADER_REGEX" -> updateHeader(wire,scope,value,baseline);
            case "PATH_REGEX" -> updatePath(wire,scope,value,rule,cfg,baseline);
            default -> updateBody(wire,scope,value,rule,cfg,baseline);
        };
    }

    private static BridgeHttp.Request updateHeader(BridgeHttp.Request wire,WorkflowTokenRules.Scope scope,
                                                   Value value,BridgeHttp.Request baseline){
        String name=scope.selector();
        String lower=name.toLowerCase(Locale.ROOT);
        if(name.isBlank()||lower.equals("host")||lower.equals("content-length")||lower.startsWith(":")
            ||lower.startsWith("x-aesbridge-")||lower.startsWith("x-cryptobridge-"))
            throw new IllegalArgumentException("このヘッダーは更新できません: "+name);
        String header=uniqueHeader(wire.headers(),name);
        int[] at=locate(header,scope);
        if(at==null)throw new IllegalArgumentException("ヘッダー内に置換位置がありません");
        if(baseline!=null&&scannerOwns(header.substring(at[0],at[1]),baselineHeader(baseline,name),scope))return wire;
        String updated=splice(header,at,render(value,Kind.RAW));
        if(updated.indexOf('\r')>=0||updated.indexOf('\n')>=0)
            throw new IllegalArgumentException("改行を含む値はヘッダーへ設定できません");
        return wire.withHeader(name,updated);
    }

    private static BridgeHttp.Request updatePath(BridgeHttp.Request wire,WorkflowTokenRules.Scope scope,Value value,
                                                 BridgeRule rule,BridgeConfig cfg,BridgeHttp.Request baseline){
        String path=wire.path();
        int[] at=locate(path,scope);
        if(at!=null){
            if(baseline!=null&&scannerOwns(path.substring(at[0],at[1]),baseline.path(),scope))return wire;
            return wire.withPath(checkedPath(splice(path,at,render(value,Kind.URL))));
        }
        if(rule!=null&&rule.requestLocation==Location.QUERY_PARAM){
            BridgeHttp.Request updated=updateEnvelope(wire,scope,value,rule,cfg,baseline,true);
            if(updated!=null)return updated;
        }
        throw new IllegalArgumentException("URL内に置換位置がありません");
    }

    private static BridgeHttp.Request updateBody(BridgeHttp.Request wire,WorkflowTokenRules.Scope scope,Value value,
                                                 BridgeRule rule,BridgeConfig cfg,BridgeHttp.Request baseline){
        if(rule!=null&&rule.requestLocation!=Location.QUERY_PARAM){
            BridgeHttp.Request updated=updateEnvelope(wire,scope,value,rule,cfg,baseline,false);
            if(updated!=null)return updated;
        }
        String body=wire.text();
        int[] at=locate(body,scope);
        if(at==null)throw new IllegalArgumentException("本文内に置換位置がありません");
        if(baseline!=null&&scannerOwns(body.substring(at[0],at[1]),textOrNull(baseline),scope))return wire;
        Kind kind=bodyKind(body,at[0],at[1],wire.header("Content-Type"));
        return wire.withText(checkedJson(body,splice(body,at,render(value,kind)))).framed();
    }

    /** Token inside the encrypted envelope. null: no envelope here, or the token is outside it. */
    private static BridgeHttp.Request updateEnvelope(BridgeHttp.Request wire,WorkflowTokenRules.Scope scope,Value value,
                                                     BridgeRule rule,BridgeConfig cfg,BridgeHttp.Request baseline,
                                                     boolean uri){
        AesCodec codec=cfg.crypto(rule,true);
        if(!requestEnvelope(wire,rule,codec))return null;
        String outer=rule.requestLocation==Location.QUERY_PARAM?wire.query():wire.text();
        String plain=codec.decrypt(CryptoEnvelope.selected(outer,rule.requestLocation,rule.requestField));
        // 1) Directly in the decrypted value: every other byte of the plaintext stays as it was.
        int[] at=locate(plain,scope);
        if(at!=null){
            if(baseline!=null&&scannerOwns(plain.substring(at[0],at[1]),baselinePlain(baseline,rule,codec),scope))return wire;
            Kind kind=bodyKind(plain,at[0],at[1],null);
            return withEnvelope(wire,rule,codec,outer,checkedJson(plain,splice(plain,at,render(value,kind))));
        }
        // 2) The regex was made from the decrypted view, whose context spans the outer message.
        BridgeHttp.Request logical=CryptoEnvelope.decryptedRequest(wire,rule,codec);
        String view=uri?logical.path():logical.text();
        at=locate(view,scope);
        if(at==null)return null;
        if(baseline!=null&&scannerOwns(view.substring(at[0],at[1]),baselineView(baseline,rule,codec,uri),scope))return wire;
        Kind kind=uri?Kind.URL:bodyKind(view,at[0],at[1],logical.header("Content-Type"));
        String changed=splice(view,at,render(value,kind));
        String newPlain=envelopePlain(changed,rule,uri);
        // The match was outside the envelope (e.g. a plain sibling field): edit the wire message instead.
        if(newPlain.equals(envelopePlain(view,rule,uri)))return null;
        return withEnvelope(wire,rule,codec,outer,newPlain);
    }
    private static String envelopePlain(String view,BridgeRule rule,boolean uri){
        if(uri){
            int q=view.indexOf('?');
            return CryptoEnvelope.pairValue(q<0?"":view.substring(q+1),rule.requestField);
        }
        return switch(rule.requestLocation){
            case JSON_FIELD -> {
                Object node=MiniJson.at(MiniJson.parse(view),rule.requestField);
                yield node instanceof String s?s:MiniJson.stringify(node);
            }
            case FORM_FIELD -> CryptoEnvelope.pairValue(view,rule.requestField);
            default -> view;
        };
    }

    /** Re-encrypt one envelope and splice only its ciphertext back into the wire message. */
    private static BridgeHttp.Request withEnvelope(BridgeHttp.Request wire,BridgeRule rule,AesCodec codec,
                                                   String outer,String plain){
        String cipher=codec.encrypt(plain);
        return switch(rule.requestLocation){
            case QUERY_PARAM -> wire.withPath(wire.pathOnly()+"?"+CryptoEnvelope.replacePair(outer,rule.requestField,cipher));
            case FORM_FIELD -> wire.withText(CryptoEnvelope.replacePair(outer,rule.requestField,cipher)).framed();
            case RAW_BODY -> wire.withText(cipher).framed();
            case JSON_FIELD -> {
                String old="\""+CryptoEnvelope.selected(outer,rule.requestLocation,rule.requestField)+"\"";
                int first=outer.indexOf(old);
                if(first>=0&&outer.indexOf(old,first+1)<0)
                    yield wire.withText(outer.substring(0,first)+"\""+cipher+"\""+outer.substring(first+old.length())).framed();
                yield wire.withText(CryptoEnvelope.replace(outer,rule.requestLocation,rule.requestField,cipher)).framed();
            }
            case NONE -> wire;
        };
    }

    /** A Scanner probe in the token field itself must survive: update only the untouched baseline value. */
    private static boolean scannerOwns(String current,String baselineText,WorkflowTokenRules.Scope scope){
        if(baselineText==null)return false;
        try{
            int[] at=locate(baselineText,scope);
            return at!=null&&!baselineText.substring(at[0],at[1]).equals(current);
        }catch(IllegalArgumentException ambiguous){return false;}
    }
    private static String baselineHeader(BridgeHttp.Request baseline,String name){
        try{return uniqueHeader(baseline.headers(),name);}catch(IllegalArgumentException missing){return null;}
    }
    private static String textOrNull(BridgeHttp.Request request){
        try{return request.text();}catch(IllegalArgumentException binary){return null;}
    }
    private static String baselinePlain(BridgeHttp.Request baseline,BridgeRule rule,AesCodec codec){
        try{
            if(!requestEnvelope(baseline,rule,codec))return null;
            String outer=rule.requestLocation==Location.QUERY_PARAM?baseline.query():baseline.text();
            return codec.decrypt(CryptoEnvelope.selected(outer,rule.requestLocation,rule.requestField));
        }catch(IllegalArgumentException unreadable){return null;}
    }
    private static String baselineView(BridgeHttp.Request baseline,BridgeRule rule,AesCodec codec,boolean uri){
        try{
            if(!requestEnvelope(baseline,rule,codec))return null;
            BridgeHttp.Request logical=CryptoEnvelope.decryptedRequest(baseline,rule,codec);
            return uri?logical.path():logical.text();
        }catch(IllegalArgumentException unreadable){return null;}
    }

    /** The group range of the single match; null when absent. More than one match is refused. */
    static int[] locate(String text,WorkflowTokenRules.Scope scope){
        if(text==null)return null;
        if(text.length()>BridgeHttp.MAX_BODY)throw new IllegalArgumentException("対象が大きすぎます");
        Matcher m=Pattern.compile(scope.token()).matcher(text);
        if(!m.find()||scope.group()>m.groupCount()||m.start(scope.group())<0)return null;
        int[] range={m.start(scope.group()),m.end(scope.group())};
        if(m.find())throw new IllegalArgumentException("一致が複数あり曖昧です");
        return range;
    }
    private static String splice(String text,int[] at,String value){
        return text.substring(0,at[0])+value+text.substring(at[1]);
    }
    private static String uniqueHeader(List<BridgeHttp.Header> headers,String name){
        String found=null;
        for(BridgeHttp.Header h:headers)if(h.name().equalsIgnoreCase(name)){
            if(found!=null)throw new IllegalArgumentException("ヘッダーが重複しています: "+name);
            found=h.value();
        }
        if(found==null)throw new IllegalArgumentException("ヘッダーがありません: "+name);
        return found;
    }
    private static String checkedPath(String path){
        if(!path.startsWith("/")||path.startsWith("//")||path.indexOf('#')>=0
            ||path.indexOf('\r')>=0||path.indexOf('\n')>=0||path.indexOf(' ')>=0)
            throw new IllegalArgumentException("置換後のURLが不正です");
        return path;
    }
    /** A JSON document must still be JSON after the replacement. */
    private static String checkedJson(String before,String after){
        if(!MiniJson.looksLikeContainer(before))return after;
        try{MiniJson.parse(before);}catch(IllegalArgumentException notJson){return after;}
        MiniJson.parse(after);
        return after;
    }

    static Kind bodyKind(String body,int start,int end,String contentType){
        if(MiniJson.looksLikeContainer(body)){
            try{
                MiniJson.parse(body);
                return insideJsonString(body,start,end)?Kind.JSON_STRING:Kind.RAW;
            }catch(IllegalArgumentException notJson){/* other text */}
        }
        if(contentType!=null&&contentType.toLowerCase(Locale.ROOT).contains("x-www-form-urlencoded"))return Kind.URL;
        if(start>0&&body.charAt(start-1)=='='&&body.matches("[^=&\\s]+=[^&\\s]*(?:&[^=&\\s]+=[^&\\s]*)*"))return Kind.URL;
        return Kind.RAW;
    }
    private static boolean insideJsonString(String input,int start,int end){
        boolean quoted=false,escaped=false;int opened=-1;
        for(int i=0;i<input.length();i++){
            char c=input.charAt(i);
            if(!quoted){if(c=='"'){quoted=true;opened=i;}continue;}
            if(escaped){escaped=false;continue;}
            if(c=='\\'){escaped=true;continue;}
            if(c=='"'){
                if(start>opened&&end<=i)return true;
                quoted=false;
            }
        }
        return false;
    }

    /** Converts between JSON-string, URL-encoded and raw text only when the two places differ. */
    static String render(Value value,Kind target){
        if(value.kind()==target||value.kind()==Kind.URL&&target==Kind.RAW)return value.raw();
        String logical=switch(value.kind()){
            case JSON_STRING -> jsonUnescape(value.raw());
            case URL -> percentDecode(value.raw());
            case RAW -> value.raw();
        };
        return switch(target){
            case RAW -> logical;
            case JSON_STRING -> jsonEscape(logical);
            case URL -> percentEncode(logical);
        };
    }
    /** The value shown in the Current column. */
    static String display(Value value){
        return value.kind()==Kind.JSON_STRING?jsonUnescape(value.raw()):value.raw();
    }
    private static String jsonUnescape(String raw){
        try{return MiniJson.parse("\""+raw+"\"") instanceof String s?s:raw;}
        catch(IllegalArgumentException malformed){return raw;}
    }
    private static String jsonEscape(String text){
        String quoted=MiniJson.stringify(text);
        return quoted.substring(1,quoted.length()-1);
    }
    /** UTF-8 percent decoding; '+' stays literal. Anything malformed is kept as it was. */
    private static String percentDecode(String raw){
        if(raw.indexOf('%')<0)return raw;
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        for(int i=0;i<raw.length();i++){
            char c=raw.charAt(i);
            if(c=='%'&&i+2<raw.length()&&hex(raw.charAt(i+1))&&hex(raw.charAt(i+2))){
                bytes.write(Integer.parseInt(raw.substring(i+1,i+3),16));i+=2;
            }else if(c<0x80)bytes.write(c);
            else return raw;
        }
        try{return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes.toByteArray())).toString();}
        catch(CharacterCodingException notUtf8){return raw;}
    }
    /** Encodes everything except unreserved characters; existing %XX sequences are kept. */
    private static String percentEncode(String text){
        StringBuilder out=new StringBuilder();
        for(int i=0;i<text.length();i++){
            char c=text.charAt(i);
            if(c=='%'&&i+2<text.length()&&hex(text.charAt(i+1))&&hex(text.charAt(i+2))){
                out.append(text,i,i+3);i+=2;continue;
            }
            if(c>='A'&&c<='Z'||c>='a'&&c<='z'||c>='0'&&c<='9'||c=='-'||c=='.'||c=='_'||c=='~'){out.append(c);continue;}
            int end=Character.isHighSurrogate(c)&&i+1<text.length()?i+2:i+1;
            for(byte b:text.substring(i,end).getBytes(StandardCharsets.UTF_8))
                out.append('%').append(String.format("%02X",b&0xff));
            i=end-1;
        }
        return out.toString();
    }
    private static boolean hex(char c){return c>='0'&&c<='9'||c>='a'&&c<='f'||c>='A'&&c<='F';}
}
