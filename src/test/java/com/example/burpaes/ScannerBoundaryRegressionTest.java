package com.example.burpaes;

import java.util.List;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import static com.example.burpaes.PayloadTransform.Location.*;

/** Previously rejected Scanner requests with both inside/outside changes. */
public final class ScannerBoundaryRegressionTest {
    private static int checks;
    private static void check(boolean condition,String message) {
        checks++;
        if (!condition) throw new AssertionError(message);
    }
    private static String enc(String v) {return URLEncoder.encode(v,StandardCharsets.UTF_8).replace("+","%20");}
    private static BridgeRule rule(String host,String method,String path,PayloadTransform.Location location,String field) {
        return new BridgeRule(true,host,"https","443",method,path,location,field,NONE,"","default","default");
    }
    private static BridgeHttp.Request original(AesCodec codec,BridgeRule rule,String json) {
        String outer="before=1&REQ_PARAM="+enc(codec.encrypt(json))+"&after=2";
        return new BridgeHttp.Request("test.sample.com",443,true,rule.requestLocation==QUERY_PARAM?"GET":"POST",
            rule.requestLocation==QUERY_PARAM?"/test?"+outer:"/form",
            List.of(new BridgeHttp.Header("Host","test.sample.com")),
            rule.requestLocation==QUERY_PARAM?new byte[0]:BridgeHttp.utf8(outer));
    }
    private static void testParameter(PayloadTransform.Location location,int messageId) {
        AesCodec codec=AdversarialRegressionTest.codec();
        BridgeRule r=rule("test.sample.com",location==QUERY_PARAM?"GET":"POST",location==QUERY_PARAM?"^/test$":"^/form$",location,"REQ_PARAM");
        BridgeEngine e=new BridgeEngine();e.apply(new BridgeConfig(codec,List.of(r)));
        String json="{\"GROUP_ID\":\"CH2612\",\"memo\":\"ok\"}";
        BridgeHttp.Request initial=original(codec,r,json);
        BridgeEngine.Stage stage=e.prepareIntruder(initial,"/GROUP_ID");
        String outer=location==QUERY_PARAM?stage.request().query():stage.request().text();
        String payload="x&evil=1+\"\\r\\n";
        // Fuzz the encrypted JSON string AND multiple unrelated parameters.
        String mutated=outer.replace("before=1","before=99")
            .replace("CH2612",payload)
            .replace("after=2","after=500&extra=1");
        BridgeHttp.Request attack=location==QUERY_PARAM?stage.request().withPath("/test?"+mutated)
            :stage.request().withText(mutated);
        BridgeEngine.Outgoing outbound=e.outgoing(attack,messageId,false,true,true);
        check(!outbound.blocked(),"Scanner should encrypt mixed edits ("+location+"): "+outbound.error());
        BridgeHttp.Request wire=outbound.request();
        check(wire.header(BridgeEngine.STAGE)==null,"stage marker removed");
        String q=location==QUERY_PARAM?wire.query():wire.text();
        check(q.contains("before=99")&&q.contains("after=500&extra=1"),"preserve unrelated changes");
        check(!q.contains("evil=1+"),"injected ampersand cannot escape encrypted parameter");
        String decoded=CryptoEnvelope.requestPlain(wire,r,codec);
        check(MiniJson.at(MiniJson.parse(decoded),"/GROUP_ID").equals(payload),"preserve exact injected string");
        check(wire.host().equals("test.sample.com")&&"test.sample.com".equals(wire.header("Host")),"retain target and Host");
        // Native Scanner may replace entire JSON field with a non-JSON probe.
        // The field remains encrypted, including any raw '&' in the payload.
        String staged=location==QUERY_PARAM?stage.request().query():stage.request().text();
        String replaced=staged.replace("%7B%22GROUP_ID%22%3A%22CH2612%22%2C%22memo%22%3A%22ok%22%7D","%7B%22not-json%22%3A%5B");
        if(!replaced.equals(staged)) {
            BridgeHttp.Request broken=location==QUERY_PARAM?stage.request().withPath("/test?"+replaced):stage.request().withText(replaced);
            var brokenResult=e.outgoing(broken,messageId+4,false,true,true);
            check(!brokenResult.blocked(),"malformed JSON crypto field is still encrypted: "+brokenResult.error());
            check(CryptoEnvelope.requestPlain(brokenResult.request(),r,codec).equals("{\"not-json\":["),"malformed JSON remains inside encrypted field");
        }
        // Scanner sometimes changes the Host header while still connecting to the same service.
        BridgeHttp.Request alteredHost=attack.withHeader("Host","test.sample.com.");
        var hostResult=e.outgoing(alteredHost,messageId+1,false,true,true);
        check(!hostResult.blocked(),"Scanner Host header probe not blocked: "+hostResult.error());
        check(hostResult.request().host().equals("test.sample.com"),"transport target unchanged");
        check(hostResult.request().header("Host").equals("test.sample.com."),"Host fuzz payload preserved");
        // No corresponding rule or ambiguous/envelope-destroyed target must be rejected.
        BridgeHttp.Request missing=attack;
        if(location==QUERY_PARAM)missing=missing.withPath(missing.path().replace("REQ_PARAM=","gone="));
        else missing=missing.withText(missing.text().replace("REQ_PARAM=","gone="));
        check(e.outgoing(missing,messageId+2,false,true,true).blocked(),"simultaneous name and ambiguous raw delimiter changes stay blocked");
        check(e.outgoing(attack,messageId+3,false,true,false).blocked(),"Intruder requires strict percent-encoded slots");
        // A changed JSON scaffold and a duplicated delimiter are ambiguous.
        // Never interpret a plaintext field fragment as a new wire parameter.
        String undecidable=staged.replace("CH2612","XX&after=evil").replace("%7B", "%5B");
        if(!undecidable.equals(staged)) {
            BridgeHttp.Request hostile=location==QUERY_PARAM?stage.request().withPath("/test?"+undecidable)
                :stage.request().withText(undecidable);
            check(e.outgoing(hostile,messageId+5,false,true,true).blocked(),
                "duplicated adjacent boundary must fail closed");
        }
    }
    private static void testHeaderFuzz() {
        AesCodec c=AdversarialRegressionTest.codec();
        BridgeRule r=rule("test.sample.com","GET","^/test$",QUERY_PARAM,"REQ_PARAM");
        BridgeEngine e=new BridgeEngine();e.apply(new BridgeConfig(c,List.of(r)));
        BridgeHttp.Request original=original(c,r,"{\"GROUP_ID\":\"CH2612\"}");
        String injected="edge\r\nX-Test-Fuzz: injection";
        BridgeHttp.Request changed=original.withHeader("X-Probe",injected);
        var scanned=e.outgoing(changed,300,false,true,true);
        check(!scanned.blocked(),"Scanner may fuzz headers with CRLF: "+scanned.error());
        check(scanned.request().header("X-Probe").equals(injected),"CRLF test value must survive");
        check(e.outgoing(changed,301,false,true,false).blocked(),"non-Scanner CRLF rejected");
    }
    private static void testJsonBody() {
        AesCodec c=AdversarialRegressionTest.codec();
        BridgeRule r=rule("test.sample.com","POST","^/json$",JSON_FIELD,"/data");
        BridgeEngine e=new BridgeEngine();e.apply(new BridgeConfig(c,List.of(r)));
        String plain="{\"GROUP_ID\":\"CH2612\"}";
        BridgeHttp.Request request=new BridgeHttp.Request("test.sample.com",443,true,"POST","/json",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),new BridgeHttp.Header("Content-Type","application/json")),
            BridgeHttp.utf8("{\"data\":\""+c.encrypt(plain)+"\"}"));
        BridgeEngine.Stage stage=e.prepareIntruder(request,"/GROUP_ID");
        // JSON is syntactically valid, but edit is outside the single chosen insertion point.
        var mutated=stage.request().withText(stage.request().text().replace("CH2612","CH2613").replace("{","{\"other\":1,"));
        var out=e.outgoing(mutated,400,false,true,true);
        check(!out.blocked(),"valid JSON scanner mutation accepted: "+out.error());
        String decoded=CryptoEnvelope.requestPlain(out.request(),r,c);
        check(decoded.contains("CH2613")&&decoded.contains("\"other\":1"),"both valid body mutations preserved");
    }
    public static void main(String[] args) {
        testParameter(QUERY_PARAM,100);
        testParameter(FORM_FIELD,200);
        testHeaderFuzz();
        testJsonBody();
        System.out.println("PASS scanner boundary regression: "+checks+" checks");
    }
}
