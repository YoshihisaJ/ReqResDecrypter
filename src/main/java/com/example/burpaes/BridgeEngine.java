package com.example.burpaes;
import java.util.*;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import static com.example.burpaes.PayloadTransform.Location;
/** Security-critical state machine, independently testable without a Burp implementation. */
public final class BridgeEngine {
    public static final String STAGE="X-AESBridge-Intruder-Stage", SEALED="X-CryptoBridge-Sealed", BLOCK="X-CryptoBridge-Blocked";
    private volatile BridgeConfig current;
    private final Map<String,Session> sessions=new LinkedHashMap<>();
    private final Map<Integer,Flight> flights=new LinkedHashMap<>();
    private static final int MAX_SESSIONS=128,MAX_FLIGHTS=4096,MAX_STAGE_BYTES=16_000_000;
    private static final long SESSION_TTL=12*60*60_000L,FLIGHT_TTL=10*60_000L;
    private record Session(BridgeConfig config,BridgeRule rule,BridgeHttp.Request original,PlainIntruderTemplate template,long created){}
    private record Flight(BridgeConfig config,BridgeRule rule,boolean proxy,long created){}
    public record Slot(int startByte,int endByte){}
    /** Slot offsets are relative to request path (query), or the body (other locations). */
    public record Stage(BridgeHttp.Request request,PlainIntruderTemplate template,boolean slotsInPath,List<Slot> slots){}
    public record Outgoing(BridgeHttp.Request request,String error){public boolean blocked(){return error!=null;}}
    public record Incoming(BridgeHttp.Response response,String plaintext,String error){}
    public BridgeConfig config(){return current;}
    public synchronized boolean hasFlight(int id){expire();return flights.containsKey(id);}
    public synchronized void apply(BridgeConfig cfg){current=cfg;sessions.clear();}
    /** Only rules currently applied are in scope. No historical rules accumulate. */
    public boolean isProtected(BridgeHttp.Request req){
        BridgeConfig cfg=current;
        return cfg!=null&&cfg.rules().stream().anyMatch(r->r.matches(req));
    }
    public synchronized int sessionCount(){expire();return sessions.size();}
    public synchronized void close(){current=null;sessions.clear();flights.clear();}
    private synchronized void expire(){long now=System.currentTimeMillis();sessions.entrySet().removeIf(e->now-e.getValue().created>SESSION_TTL);
        flights.entrySet().removeIf(e->now-e.getValue().created>FLIGHT_TTL);
    }
    public BridgeRule matching(BridgeHttp.Request r){BridgeConfig c=current;return c==null?null:c.matching(r);}
    public String plaintext(BridgeHttp.Request req,BridgeRule r,BridgeConfig cfg){return CryptoEnvelope.requestPlain(req,r,cfg.crypto(r,true));}
    private synchronized String remember(BridgeConfig cfg,BridgeRule r,BridgeHttp.Request original,PlainIntruderTemplate template){
        expire();
        if(cfg==null||cfg!=current)throw new IllegalArgumentException("CB-CONFIG: 設定が変更されました。リクエストを開き直してください");
        if(template==null){
            for(var entry:sessions.entrySet()){
                Session prior=entry.getValue();
                if(prior.template==null&&prior.config==cfg&&prior.rule==r){
                    try{sameTarget(original,prior.original);return entry.getKey();}catch(RuntimeException ignored){}
                }
            }
            original=original.withBody(new byte[0]);
        }
        if(sessions.size()>=MAX_SESSIONS)throw new IllegalArgumentException("CB-LIMIT: セッション上限です。Intruderセッションを無効化してください");
        long size=sessions.values().stream().mapToLong(v->v.original.bodySize()+(v.template==null?0:v.template.visibleJson().length()*2L)).sum();
        size+=original.bodySize()+(template==null?0:template.visibleJson().length()*2L);
        if(size>MAX_STAGE_BYTES)throw new IllegalArgumentException("CB-LIMIT: セッション保存容量が上限です");
        String token=UUID.randomUUID().toString().replace("-","");
        sessions.put(token,new Session(cfg,r,original,template,System.currentTimeMillis()));return token;
    }
    public Stage prepareIntruder(BridgeHttp.Request original,String filter){
        BridgeConfig cfg=current;BridgeRule r=cfg==null?null:cfg.matching(original);
        if(r==null||r.requestLocation==Location.NONE)throw new IllegalArgumentException("要求の暗号化ルールがありません");
        validateAuthority(original);String plain=plaintext(original,r,cfg);
        PlainIntruderTemplate t=PlainIntruderTemplate.prepare(plain,filter);
        String token=remember(cfg,r,original,t);
        BridgeHttp.Request staged;
        boolean inPath=false;
        List<Slot> slots=new ArrayList<>();
        if(r.requestLocation==Location.QUERY_PARAM || r.requestLocation==Location.FORM_FIELD){
            // Query/form fields must remain where the original API expects them.
            // Never create a plaintext body for a GET/query-parameter request.
            PlainIntruderTemplate.EncodedParameter encoded=t.encodedForParameter();
            String current=r.requestLocation==Location.QUERY_PARAM?original.query():original.text();
            String changed=CryptoEnvelope.replacePairEncoded(current,r.requestField,encoded.value());
            int start=CryptoEnvelope.pairValueByteOffset(changed,r.requestField);
            if(r.requestLocation==Location.QUERY_PARAM){
                staged=original.withPath(original.pathOnly()+"?"+changed).withHeader(STAGE,token);
                start+=BridgeHttp.utf8(original.pathOnly()+"?").length;
                inPath=true;
            }else{
                staged=original.withText(changed).withHeader(STAGE,token).framed();
            }
            for(var p:encoded.positions())slots.add(new Slot(start+p.startByte(),start+p.endByte()));
        }else{
            staged=original.withText(t.visibleJson()).withHeader("Content-Type","application/json; charset=utf-8")
                .without("Content-Encoding").withHeader(STAGE,token).framed();
            for(var p:t.positions())slots.add(new Slot(p.startByte(),p.endByte()));
        }
        return new Stage(staged,t,inPath,List.copyOf(slots));
    }
    /** Repeater never returns a plaintext HTTP request, even before the global handler. */
    public BridgeHttp.Request edit(BridgeHttp.Request original,BridgeConfig cfg,BridgeRule r,String plain){
        BridgeConfig live=current;
        if(cfg==live){
            if(cfg==null||cfg.matching(original)!=r)throw new IllegalArgumentException("CB-CONFIG: 表示後に設定が変更されました。元の通信を開き直してください");
            validateAuthority(original);BridgeHttp.Request encrypted=CryptoEnvelope.encrypt(original,r,cfg.crypto(r,true),plain);
            return seal(encrypted,cfg,r);
        }
        // The edit tab holds a snapshot captured before a no-op re-apply (Apply, project
        // reopen, workflow change). When key and rules are unchanged, re-encrypt with the
        // live config and rule instead of forcing the user to reopen the request. A real
        // change to the key or any rule still fails sameCrypto and is refused.
        if(cfg==null||live==null||!cfg.sameCrypto(live))
            throw new IllegalArgumentException("CB-CONFIG: 表示後に設定が変更されました。元の通信を開き直してください");
        BridgeRule rule=live.matching(original);
        if(rule==null||!rule.sameShape(r))
            throw new IllegalArgumentException("CB-CONFIG: 表示後に設定が変更されました。元の通信を開き直してください");
        validateAuthority(original);
        BridgeHttp.Request encrypted=CryptoEnvelope.encrypt(original,rule,live.crypto(rule,true),plain);
        return seal(encrypted,live,rule);
    }
    /** Scanner insertion points return already-encrypted wire requests without UI-session tokens. */
    public BridgeHttp.Request scannerEdit(BridgeHttp.Request original,BridgeConfig cfg,BridgeRule r,String plain){
        if(cfg==null||cfg!=current||cfg.matching(original)!=r)
            throw new IllegalArgumentException("CB-CONFIG: Scanner中に設定が変更されました");
        BridgeHttp.Request clean=original.without(STAGE).without(SEALED);
        return CryptoEnvelope.encrypt(clean,r,cfg.crypto(r,true),plain);
    }
    public BridgeHttp.Request seal(BridgeHttp.Request encrypted,BridgeConfig cfg,BridgeRule r){return encrypted.withHeader(SEALED,remember(cfg,r,encrypted,null));}
    public static BridgeHttp.Request blockedPlaceholder(BridgeHttp.Request original,String reason){
        String token=reason==null||reason.isBlank()?"1"
            :URLEncoder.encode(reason.length()>250?reason.substring(0,250):reason,StandardCharsets.UTF_8);
        return original.withBody(new byte[0]).withHeader(BLOCK,token).framed();
    }
    private static String blockedReason(String token){
        if(token==null||token.isBlank()||token.equals("1"))return null;
        try{String decoded=URLDecoder.decode(token,StandardCharsets.UTF_8).strip();return decoded.isEmpty()?null:decoded;}
        catch(RuntimeException e){return null;}
    }
    private static boolean internal(String n){String s=n.toLowerCase(Locale.ROOT);return s.startsWith("x-aesbridge-")||s.startsWith("x-cryptobridge-");}
    private static void validateInternal(BridgeHttp.Request r){
        for(BridgeHttp.Header h:r.headers())if(internal(h.name())&&!h.name().equalsIgnoreCase(STAGE)&&!h.name().equalsIgnoreCase(SEALED)&&!h.name().equalsIgnoreCase(BLOCK))throw new IllegalArgumentException("CB-STAGE: 未対応の内部ヘッダーです");
        for(String n:List.of(STAGE,SEALED,BLOCK))if(r.headerCount(n)>1)throw new IllegalArgumentException("CB-STAGE: 内部ヘッダーが重複しています");
        if(r.header(STAGE)!=null&&r.header(SEALED)!=null)throw new IllegalArgumentException("CB-STAGE: セッション指定が衝突しています");
        if(r.header(BLOCK)!=null){
            String reason=blockedReason(r.header(BLOCK));
            throw new IllegalArgumentException(reason==null
                ?"CB-EDIT: 編集内容を暗号化できませんでした。平文編集タブ下部の状態表示を確認してください"
                :"CB-EDIT: 編集内容を暗号化できませんでした（平文編集タブ）: "+reason);
        }
    }
    public static void validateAuthority(BridgeHttp.Request r){
        if(!r.path().startsWith("/")||r.path().startsWith("//")||r.path().indexOf('\r')>=0||r.path().indexOf('\n')>=0)throw new IllegalArgumentException("CB-TARGET: 対象パスが不正です");
        if(r.headerCount("Host")>1)throw new IllegalArgumentException("CB-TARGET: Hostヘッダーが重複しています");
        String h=r.header("Host");if(h==null)return;
        try{URI u=new URI((r.secure()?"https://":"http://")+h);
            int port=u.getPort()<0?(r.secure()?443:80):u.getPort();
            if(u.getHost()==null||!u.getHost().equalsIgnoreCase(r.host())||port!=r.port()||u.getRawUserInfo()!=null||!u.getRawPath().isEmpty()||u.getRawQuery()!=null||u.getRawFragment()!=null)throw new Exception();
        }catch(Exception e){throw new IllegalArgumentException("CB-TARGET: Hostヘッダーと接続先のホスト・ポートが一致しません");}
    }
    private static void sameTarget(BridgeHttp.Request a,BridgeHttp.Request b){sameTarget(a,b,false);}
    private static void sameTarget(BridgeHttp.Request a,BridgeHttp.Request b,boolean scanner){
        if(!a.host().equalsIgnoreCase(b.host())||a.port()!=b.port()||a.secure()!=b.secure()||!a.method().equals(b.method())
            ||(!scanner&&!a.pathOnly().equals(b.pathOnly())))
            throw new IllegalArgumentException("CB-TARGET: セッション作成時の接続先・パス・HTTPメソッドが変更されています");
        // Scanner may test another path within the same configured API rule.
        // The rule identity is independently checked after this method returns.
        // Never let Scanner change the actual connection service or HTTP method.
        if(!scanner)validateAuthority(a);
    }
    /** A Scanner audit launched with Intruder's defined insertion points uses
     * the authenticated stage's original crypto profile. The Scanner may mutate
     * the path and method as part of its probes, so neither is a reliable rule
     * selector. Never let it change the actual transport authority instead. */
    private static void scannerStagedTarget(BridgeHttp.Request now,Session session){
        BridgeHttp.Request base=session.original;
        if(!now.host().equalsIgnoreCase(base.host())||now.port()!=base.port()||now.secure()!=base.secure())
            throw new IllegalArgumentException("CB-TARGET: Scannerの接続先が変更されています");
        if(!now.path().startsWith("/")||now.path().startsWith("//")
            ||now.path().indexOf('\r')>=0||now.path().indexOf('\n')>=0)
            throw new IllegalArgumentException("CB-TARGET: Scannerの対象パスが不正です");
    }
    private record ScannerStaged(BridgeHttp.Request request,String plaintext) {}
    private record Difference(int oldStart,int oldEnd,int newEnd) {
        int delta(){return newEnd-oldEnd;}
    }
    private static Difference difference(String expected,String current){
        int prefix=0,limit=Math.min(expected.length(),current.length());
        while(prefix<limit&&expected.charAt(prefix)==current.charAt(prefix))prefix++;
        int suffix=0;
        while(suffix<expected.length()-prefix&&suffix<current.length()-prefix
            &&expected.charAt(expected.length()-1-suffix)==current.charAt(current.length()-1-suffix))suffix++;
        return new Difference(prefix,expected.length()-suffix,current.length()-suffix);
    }
    /** Find a unique parameter value start even when a Scanner payload contains
     * raw '&' or '=' characters within the encrypted field. */
    private static int parameterValueStart(String outer,String field) {
        int offset=0,found=0,at=-1;
        for(String token:outer.split("&",-1)) {
            int eq=token.indexOf('=');
            if(eq>=0) {
                try {
                    if(URLDecoder.decode(token.substring(0,eq),StandardCharsets.UTF_8).equals(field)) {
                        at=offset+eq+1;found++;
                    }
                }catch(IllegalArgumentException ignored){}
            }
            offset+=token.length()+1;
        }
        if(found!=1)throw new IllegalArgumentException("CB-INTRUDER: 暗号化対象パラメータを特定できません");
        return at;
    }
    private static int[] ciphertextValueRange(String outer,String field) {
        int at=parameterValueStart(outer,field);
        int end=outer.indexOf('&',at);
        return new int[]{at,end<0?outer.length():end};
    }
    /** Locate only the encrypted field. Scanner is free to change unrelated query/form
     * values, so a whole-request diff is not a valid insertion-point algorithm.
     * The next ORIGINAL parameter name provides an anchor for malformed JSON probes.
     * Ambiguous anchors are rejected rather than leaking plaintext into the URL. */
    private static int scannerFieldEnd(String outer,int from,
            PlainIntruderTemplate.EncodedParameter encoded,String originalOuter,String field) {
        String expected=encoded.value();
        if(outer.startsWith(expected,from))return from+expected.length();
        if(encoded.positions().isEmpty())throw new IllegalArgumentException("CB-INTRUDER: 挿入位置がありません");
        int firstStart=encoded.positions().get(0).startByte();
        String prefix=expected.substring(0,firstStart);
        int lastEnd=encoded.positions().get(encoded.positions().size()-1).endByte();
        String suffix=expected.substring(lastEnd);
        if(outer.startsWith(prefix,from)&&!suffix.isEmpty()) {
            int result=-1,at=from;
            while((at=outer.indexOf(suffix,at))>=0) {
                int end=at+suffix.length();
                if(end==outer.length()||outer.charAt(end)=='&') {
                    if(result>=0)throw new IllegalArgumentException("CB-INTRUDER: 暗号化領域の終端が曖昧です");
                    result=end;
                }
                at++;
            }
            if(result>=0)return result;
        }
        // The last original field has no outer delimiter. Raw '&' in its Scanner
        // payload is part of the staged PLAINTEXT and must be encrypted, not parsed
        // as a new outer query parameter.
        int[] originalValue=ciphertextValueRange(originalOuter,field);
        if(originalValue[1]==originalOuter.length())return outer.length();
        int nextStart=originalValue[1]+1;
        int nameEnd=originalOuter.indexOf('=',nextStart);
        int tokenEnd=originalOuter.indexOf('&',nextStart);
        if(tokenEnd<0)tokenEnd=originalOuter.length();
        if(nameEnd<0||nameEnd>tokenEnd)nameEnd=tokenEnd;
        String nextMarker="&"+originalOuter.substring(nextStart,nameEnd)
            +(nameEnd<tokenEnd?"=":"");
        if(nextMarker.length()<2)throw new IllegalArgumentException("CB-INTRUDER: 次の外側パラメータが不正です");
        int marker=outer.indexOf(nextMarker,from);
        if(marker<0||outer.indexOf(nextMarker,marker+1)>=0)
            throw new IllegalArgumentException("CB-INTRUDER: 暗号化領域の境界が変更されています");
        return marker;
    }
    private record ScannerField(int start,int end) {}
    /** Find a unique parameter field even when Scanner changes its NAME. If no
     * original-name field exists, its staged JSON scaffold must identify it.
     * Anything ambiguous is rejected before plaintext can leave Burp. */
    private static ScannerField scannerParameterField(String nowOuter,String originalOuter,
            String field,PlainIntruderTemplate template) {
        int start=parameterValueStartIfPresent(nowOuter,field);
        var encoded=template.encodedForParameter();
        if(start>=0)return new ScannerField(start,
            scannerFieldEnd(nowOuter,start,encoded,originalOuter,field));
        int offset=0;
        ScannerField found=null;
        for(String item:nowOuter.split("&",-1)) {
            int eq=item.indexOf('=');
            if(eq>=0) {
                String raw=item.substring(eq+1);
                boolean matches=false;
                try {template.reassembleScannerEncodedValue(raw);matches=true;}
                catch(IllegalArgumentException ignored) {}
                if(matches) {
                    if(found!=null)throw new IllegalArgumentException("CB-INTRUDER: 暗号化対象パラメータが曖昧です");
                    found=new ScannerField(offset+eq+1,offset+item.length());
                }
            }
            offset+=item.length()+1;
        }
        if(found==null)found=anchoredScannerField(nowOuter,originalOuter,field);
        if(found==null)throw new IllegalArgumentException("CB-INTRUDER: 暗号化対象パラメータを特定できません");
        return found;
    }
    /** Native Scanner checks can replace both the name and the value of an
     * Intruder-defined query/form position. If all surrounding original fields
     * are byte-identical, the one intervening field is still unambiguous even
     * when the stage's JSON scaffold has been destroyed. Never use a bare
     * parameter ordinal when neighbouring fields also changed. */
    private static ScannerField anchoredScannerField(String current,String original,String field){
        int offset=0,found=0,tokenStart=-1,tokenEnd=-1;
        for(String token:original.split("&",-1)){
            int eq=token.indexOf('=');
            if(eq>=0){
                try{if(URLDecoder.decode(token.substring(0,eq),StandardCharsets.UTF_8).equals(field)){
                    tokenStart=offset;tokenEnd=offset+token.length();found++;
                }}catch(IllegalArgumentException ignored){}
            }
            offset+=token.length()+1;
        }
        if(found!=1)return null;
        String prefix=original.substring(0,tokenStart);
        String suffix=original.substring(tokenEnd);
        if(!current.startsWith(prefix)||!current.endsWith(suffix))return null;
        int end=current.length()-suffix.length();
        if(end<prefix.length()||(!suffix.isEmpty()&&current.indexOf(suffix,prefix.length())!=end))return null;
        String middle=current.substring(prefix.length(),end);
        int eq=middle.indexOf('=');
        if(eq<0||middle.substring(0,eq).indexOf('&')>=0)return null;
        return new ScannerField(prefix.length()+eq+1,end);
    }
    /** A Scanner parameter-removal probe is safe to forward without encryption
     * only when the selected encrypted field is COMPLETELY absent, and every
     * other original parameter remains byte-identical and in the same order.
     * This prevents a plaintext template from being relocated into another
     * parameter during a multi-point Scanner mutation. */
    private static boolean confirmedParameterRemoval(String originalOuter,String currentOuter,String field) {
        String[] original=originalOuter.split("&",-1);
        String[] current=currentOuter.isEmpty()?new String[0]:currentOuter.split("&",-1);
        if(original.length!=current.length+1)return false;
        int from=0,to=0,removed=0;
        while(from<original.length) {
            String expected=original[from++];
            int expectedEq=expected.indexOf('=');
            String name=expectedEq<0?expected:expected.substring(0,expectedEq);
            String decoded;
            try{decoded=URLDecoder.decode(name,StandardCharsets.UTF_8);}
            catch(IllegalArgumentException invalid){return false;}
            if(decoded.equals(field)) {removed++;continue;}
            if(to>=current.length)return false;
            String observed=current[to++];
            int observedEq=observed.indexOf('=');
            String observedName=observedEq<0?observed:observed.substring(0,observedEq);
            if(!expected.equals(observed))return false;
        }
        return removed==1&&to==current.length;
    }

    private static int parameterValueStartIfPresent(String outer,String field) {
        int offset=0,found=0,at=-1;
        for(String token:outer.split("&",-1)) {
            int eq=token.indexOf('=');
            if(eq>=0) {
                try{if(URLDecoder.decode(token.substring(0,eq),StandardCharsets.UTF_8).equals(field)) {
                    at=offset+eq+1;found++;
                }}catch(IllegalArgumentException ignored){}
            }
            offset+=token.length()+1;
        }
        if(found>1)throw new IllegalArgumentException("CB-INTRUDER: 暗号化対象パラメータが重複しています");
        return at;
    }
    /** Scanner must only encrypt the identified value, preserving the complete
     * original query/form and unrelated fuzzed fields byte-for-byte. */
    private static ScannerStaged scannerStaged(BridgeHttp.Request now,Session session,BridgeRule rule,AesCodec codec){
        PlainIntruderTemplate template=session.template;
        if(rule.requestLocation==Location.QUERY_PARAM||rule.requestLocation==Location.FORM_FIELD){
            boolean query=rule.requestLocation==Location.QUERY_PARAM;
            String cipherOuter=query?session.original.query():session.original.text();
            String currentOuter=query?now.query():now.text();
            ScannerField target;
            try {
                target=scannerParameterField(currentOuter,cipherOuter,rule.requestField,template);
            } catch(IllegalArgumentException missing) {
                if(!confirmedParameterRemoval(cipherOuter,currentOuter,rule.requestField))throw missing;
                // A Scanner removal test sends no encrypted field at all. The
                // staged plaintext has also disappeared, so there is nothing
                // to encrypt and no template content to leak.
                return new ScannerStaged(query?now.without(STAGE):now.without(STAGE).framed(),"");
            }
            String observed=currentOuter.substring(target.start(),target.end());
            String plaintext;
            try {plaintext=template.reassembleScannerEncodedValue(observed);}
            catch (IllegalArgumentException noSingleSlot) {
                // A Scanner probe may replace the entire plaintext field. Its
                // outer boundary must already have been unambiguously located.
                plaintext=PlainIntruderTemplate.decodeScannerEncoded(observed);
            }
            String encryptedValue=URLEncoder.encode(codec.encrypt(plaintext),StandardCharsets.UTF_8);
            String wireOuter=currentOuter.substring(0,target.start())+encryptedValue
                +currentOuter.substring(target.end());
            BridgeHttp.Request wire=query
                ?now.withPath(now.pathOnly()+"?"+wireOuter)
                :now.withText(wireOuter).framed();
            return new ScannerStaged(wire.without(STAGE),plaintext);
        }
        String expected=template.visibleJson(),current=now.text();
        Difference diff=difference(expected,current);
        String plain=expected;
        if(!expected.equals(current)){
            boolean validJson=false;
            try{if(MiniJson.looksLikeContainer(current)){MiniJson.parse(current);validJson=true;}}catch(RuntimeException ignored){}
            if(validJson) {
                plain=current;
            }else{
            byte[] bytes=expected.getBytes(StandardCharsets.UTF_8);
            boolean found=false;
            for(int i=0;i<template.positions().size();i++){
                var slot=template.positions().get(i);
                int a=new String(bytes,0,slot.startByte(),StandardCharsets.UTF_8).length();
                int b=new String(bytes,0,slot.endByte(),StandardCharsets.UTF_8).length();
                if(diff.oldStart()>=a&&diff.oldEnd()<=b){
                    plain=template.reassembleScannerSlot(i,current.substring(a,b+diff.delta()));
                    found=true;break;
                }
            }
            // If a native Scanner payload changed the JSON scaffold rather than
            // one selected value, encrypt the entire mutated plaintext body.
            if(!found)plain=current;
            }
        }
        BridgeHttp.Request base=now.withBody(session.original.body()).without(STAGE);
        return new ScannerStaged(base.withHeader("Content-Type",session.original.header("Content-Type"))
            .withHeader("Content-Encoding",session.original.header("Content-Encoding")),plain);
    }
    /**
     * Implicit plaintext conversion is enabled ONLY for interactive tools that can
     * deliberately edit the outer HTTP request. Intruder requires an authenticated
     * staging token; never silently process an attacker-controlled plaintext template.
     * The four-argument form is opt-in for the adapter; core callers remain strict.
     */
    public synchronized Outgoing outgoing(BridgeHttp.Request request,int id,boolean proxy){
        return outgoing(request,id,proxy,false,false);
    }
    public synchronized Outgoing outgoing(BridgeHttp.Request request,int id,boolean proxy,boolean allowPlaintext){
        return outgoing(request,id,proxy,allowPlaintext,false);
    }
    public synchronized Outgoing outgoing(BridgeHttp.Request request,int id,boolean proxy,boolean allowPlaintext,boolean scanner){
        expire();String plain="";
        // A native Scanner probe carries no extension metadata. Its target field
        // holds only ciphertext or Scanner's own attack payload; the user's
        // plaintext secret exists solely as the ciphertext in the base request and
        // never appears here. So when such a probe cannot be encrypted (the field
        // was removed, renamed, duplicated, or is otherwise unprocessable), forward
        // it UNCHANGED instead of dropping it, so the insertion point is still
        // exercised and scan coverage is not lost. A STAGE token means the body is
        // a plaintext template that must never leave Burp unencrypted; SEALED/BLOCK
        // carry a session token or editor state. All three keep the strict
        // fail-closed path. Only Scanner fails open, and only with no metadata.
        boolean scannerNative=scanner&&request.header(STAGE)==null&&request.header(SEALED)==null&&request.header(BLOCK)==null;
        try{
            validateInternal(request);
            if(!scanner)for(BridgeHttp.Header h:request.headers())if(h.hasLineBreak())
                throw new IllegalArgumentException("CB-HDR: ヘッダー内に改行があります");
            BridgeConfig cfg=current;BridgeRule r;
            BridgeHttp.Request wire=request;
            String stage=request.header(STAGE),sealed=request.header(SEALED);
            // Scanner can inherit an edit-tab token from a base request that was
            // saved before the current project settings were applied. Unlike an
            // Intruder STAGE (which represents unencrypted template content), a
            // SEALED request is already encrypted and can be handled by the normal
            // Scanner wire/plaintext path after removing its obsolete metadata.
            // Other tools keep the token in a tab or attack template, so they recover the
            // same way once the session is gone. The normal path below still refuses
            // plaintext unless that tool may encrypt it. Proxy has no valid token to lose.
            if(stage==null&&sealed!=null&&(scanner||!proxy&&!liveSession(sealed,cfg))){
                if(cfg==null||cfg.matching(request)==null)
                    throw new IllegalArgumentException("CB-STAGE: 対象API設定がありません");
                request=request.without(SEALED);
                sealed=null;
                wire=request;
            }
            if(stage!=null||sealed!=null){
                Session session=sessions.get(stage!=null?stage:sealed);
                if(session==null||cfg==null||session.config!=cfg)throw new IllegalArgumentException(stage!=null
                    ?"CB-STAGE: Intruderのセッションが無効です。右クリックの「Intruderへ送信」からやり直してください"
                    :"CB-STAGE: セッションが無効です。対象通信を送り直してください");
                if(scanner&&stage!=null&&session.template!=null){
                    scannerStagedTarget(request,session);
                    r=session.rule;
                }else{
                    sameTarget(request,session.original,scanner);
                    r=cfg.matching(request);
                    if(r!=session.rule)throw new IllegalArgumentException("CB-RULE: APIルールが変更されました");
                }
                if(stage!=null){
                    if(session.template==null)throw new IllegalArgumentException("CB-STAGE: Intruderセッションではありません");
                    if(scanner){
                        ScannerStaged rewritten=scannerStaged(request,session,r,cfg.crypto(r,true));
                        plain=rewritten.plaintext();
                        wire=(r.requestLocation==Location.QUERY_PARAM||r.requestLocation==Location.FORM_FIELD)
                            ?rewritten.request():CryptoEnvelope.encrypt(rewritten.request(),r,cfg.crypto(r,true),plain);
                    }else{
                        if(r.requestLocation==Location.QUERY_PARAM){
                            CryptoEnvelope.checkPairLayout(session.original.query(),request.query(),r.requestField);
                            if(!Arrays.equals(request.body(),session.original.body()))
                                throw new IllegalArgumentException("CB-INTRUDER: クエリ攻撃中にHTTP本文が変更されました");
                            plain=session.template.reassemble(CryptoEnvelope.pairValue(request.query(),r.requestField));
                        }else if(r.requestLocation==Location.FORM_FIELD){
                            CryptoEnvelope.checkPairLayout(session.original.text(),request.text(),r.requestField);
                            plain=session.template.reassemble(CryptoEnvelope.pairValue(request.text(),r.requestField));
                        }else{
                            plain=session.template.reassemble(request.text());
                        }
                        BridgeHttp.Request baseForEncryption=(r.requestLocation==Location.QUERY_PARAM
                            ||r.requestLocation==Location.FORM_FIELD)?request:request.withBody(session.original.body());
                        wire=baseForEncryption.withHeader("Content-Type",session.original.header("Content-Type"))
                            .withHeader("Content-Encoding",session.original.header("Content-Encoding"))
                            .without(STAGE);
                        wire=CryptoEnvelope.encrypt(wire,r,cfg.crypto(r,true),plain);
                    }
                }else{
                    if(session.template!=null)throw new IllegalArgumentException("CB-STAGE: 編集セッションではありません");
                    wire=request.without(SEALED);
                    plain=plaintext(wire,r,cfg);
                }
            }else{
                r=cfg==null?null:cfg.matching(request);
                if(r==null){
                    return new Outgoing(request,null);
                }
                // Scanner's native checks deliberately alter Host/authority headers.
                // Match scope using the immutable connection service, not the
                // fuzzed Host header. Other Burp tools keep strict validation.
                if(!scanner)validateAuthority(request);
                if(r.requestLocation!=Location.NONE){
                    AesCodec codec=cfg.crypto(r,true);
                    String selected=CryptoEnvelope.selectedForOutgoing(ruleInput(request,r),r.requestLocation,r.requestField);
                    if(CryptoEnvelope.encryptedValueShape(ruleInput(request,r),r.requestLocation,r.requestField,codec)){
                        // Cipher-shaped inputs stay byte-identical. A bad key or
                        // padding is NOT evidence that an item should be re-encrypted.
                        // Malformed ciphertext is blocked rather than guessed at.
                        try{plain=codec.decrypt(selected);}
                        catch(RuntimeException e){
                            if(!scanner)throw new IllegalArgumentException("CB-WIRE: 暗号文形式ですが復号できません。鍵・IV・方式・文字コードを確認してください（送信を遮断）");
                            // A native Scanner probe can deliberately damage ciphertext.
                            // Preserve the corrupted but correctly shaped ciphertext so
                            // the server responds to the actual probe instead of Burp
                            // reporting a local Network Error.
                        }
                    }else{
                        if(!allowPlaintext)throw new IllegalArgumentException("CB-PLAIN: 暗号化されていないデータです。Intruderは拡張の右クリックから開始してください");
                        if(request.header("Content-Encoding")!=null&&!request.header("Content-Encoding").equalsIgnoreCase("identity"))
                            throw new IllegalArgumentException("CB-COMPRESS: 圧縮リクエストの平文自動暗号化には未対応です");
                        plain=selected;
                        wire=CryptoEnvelope.encrypt(request,r,codec,plain);
                    }
                }
            }
            if(flights.size()>=MAX_FLIGHTS&&!flights.containsKey(id))throw new IllegalArgumentException("CB-LIMIT: 未完了通信が4096件に達しました。並列数を下げてください");
            flights.put(id,new Flight(cfg,r,proxy,System.currentTimeMillis()));
            return new Outgoing(wire,null);
        }catch(RuntimeException e){
            // Fail open only for a native Scanner probe (see scannerNative above):
            // forward it unmodified so the insertion point is still diagnosed. No
            // flight is recorded, so its response passes through untouched too.
            if(scannerNative)return new Outgoing(request,null);
            return new Outgoing(null,safeError(e));
        }
    }
    private boolean liveSession(String token,BridgeConfig cfg){
        Session session=sessions.get(token);
        return session!=null&&session.config==cfg;
    }
    private static String ruleInput(BridgeHttp.Request request,BridgeRule r){
        return r.requestLocation==Location.QUERY_PARAM?request.query():request.text();
    }
    public Incoming incoming(BridgeHttp.Response response,int id){
        Flight f;
        synchronized(this){expire();f=flights.remove(id);}
        if(f==null)return new Incoming(response,"",null);
        if(f.rule.responseLocation==Location.NONE)return new Incoming(response,"",null);
        try{
            AesCodec codec=f.config.crypto(f.rule,false);
            // Scanner probes can legitimately provoke plaintext HTML, JSON errors,
            // empty responses or redirects. None of these is encrypted input.
            // Keep the actual server response without logging a decode failure.
            if(!CryptoEnvelope.responseCiphertextShaped(response,f.rule,codec))
                return new Incoming(response,"",null);
            BridgeHttp.Response plain=CryptoEnvelope.decryptedResponse(response,f.rule,codec);
            // Browser-facing Proxy responses stay encrypted; diagnostic tools get plaintext.
            return new Incoming(f.proxy?response:plain,plain.display(),null);
        }catch(RuntimeException e){return new Incoming(response,"",safeError(e));}
    }
    public static String safeError(RuntimeException e){String m=e.getMessage();if(m==null)return "CB-ERROR: 処理できません（"+e.getClass().getSimpleName()+"）";return m.length()>250?m.substring(0,250):m;}
}
