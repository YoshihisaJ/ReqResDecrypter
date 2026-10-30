package com.example.burpaes;
import java.util.*;
import static com.example.burpaes.PayloadTransform.Location;
/** Required features + negative assertions for removed side effects. */
public final class LeanRegressionTest {
    static int checks;
    static void ok(boolean x,String m){checks++;if(!x)throw new AssertionError(m);}
    public static void main(String[] args)throws Exception{
        AesCodec codec=AdversarialRegressionTest.codec();
        BridgeRule rule=AdversarialRegressionTest.fieldRule(Location.JSON_FIELD,Location.RAW_BODY);
        BridgeConfig cfg=new BridgeConfig(codec,List.of(rule));BridgeEngine engine=new BridgeEngine();engine.apply(cfg);
        BridgeHttp.Request wire=AdversarialRegressionTest.encryptedRequest(Location.JSON_FIELD,"{\"GROUP_ID\":\"OS2701\"}",codec);
        ok(engine.isProtected(wire),"active configured API matches");
        ok(engine.outgoing(wire,101,true).request()==wire,"Proxy request wire untouched");
        BridgeHttp.Response ciphertext=AdversarialRegressionTest.response(codec.encrypt("{\"ok\":true}"));
        var incoming=engine.incoming(ciphertext,101);
        ok(incoming.response()==ciphertext,"Proxy ciphertext response unchanged");
        ok(incoming.plaintext().contains("ok"),"Proxy response can decrypt for display");
        BridgeHttp.Request edited=engine.edit(wire,cfg,rule,"{\"GROUP_ID\":\"EDIT\"}");
        ok(codec.decrypt(CryptoEnvelope.selected(edited.text(),Location.JSON_FIELD,"/data")).contains("EDIT"),"Repeater output encrypted");
        ok(!engine.outgoing(edited,102,false).blocked(),"Repeater sealed request accepted");
        var intruder=engine.prepareIntruder(wire,"/GROUP_ID");
        ok(intruder.template().positions().size()==1,"Intruder auto positions");
        var send=engine.outgoing(intruder.request(),103,false);
        ok(!send.blocked()&&send.request().header(BridgeEngine.STAGE)==null,"Intruder ciphertext sent without stage header");
        ok(engine.outgoing(wire.withHeader("X-CryptoBridge-Proxy-Plain","bad"),104,false).blocked(),"obsolete Proxy metadata rejected");
        engine.apply(null);
        ok(!engine.isProtected(wire),"past API scopes not accumulated");
        ok(engine.outgoing(intruder.request(),106,false).blocked(),"stopped Intruder stage blocked");
        ok(engine.outgoing(edited,107,false).blocked(),"stopped Repeater stage blocked");
        ok(engine.sessionCount()==0,"sessions invalidated on stop");
        WorkflowRuntime runtime=new WorkflowRuntime();
        WorkflowTokenRules.Scope take=new WorkflowTokenRules.Scope("https","api.example.com","443","/one",
            "\\\"token\\\":\\\"([^\\\"]+)\\\"","RESPONSE_BODY_REGEX","","",1,"");
        List<WorkflowTokenRules.Scope> updates=List.of(
            new WorkflowTokenRules.Scope("https","api.example.com","443","/next/*","/next/(old)","","PATH_REGEX","",1,""),
            new WorkflowTokenRules.Scope("https","api.example.com","443","/next/*","Bearer (old)","","HEADER_REGEX","Authorization",1,""),
            new WorkflowTokenRules.Scope("https","api.example.com","443","/next/*","\\\"token\\\":\\\"([^\\\"]+)\\\"","","BODY_REGEX","",1,""));
        WorkflowTokenRules.Token token=new WorkflowTokenRules.Token("macro-token","Macro Token","macroToken",true,
            WorkflowTokenRules.NONE,WorkflowTokenRules.NONE,List.of(take),updates);
        runtime.configure(List.of(token),true);WorkflowTrafficRuntime traffic=new WorkflowTrafficRuntime(runtime);
        BridgeHttp.Request first=AdversarialRegressionTest.request("/one","{}");
        BridgeHttp.Response firstResponse=new BridgeHttp.Response(200,List.of(new BridgeHttp.Header("Content-Type","application/json")),
            BridgeHttp.utf8("{\"token\":\"fresh\"}"));
        traffic.beforeRequest(first,201,cfg);
        ok(traffic.afterResponse(201,first,firstResponse).takes()==1,"matching response automatically takes token");
        traffic.beforeRequest(first,211,cfg);
        ok(runtime.current().isEmpty(),"starting a new take invalidates the previous token immediately");
        BridgeHttp.Request second=AdversarialRegressionTest.request("/next/old","{\"token\":\"old\"}")
            .withHeader("Authorization","Bearer old");
        ok(Arrays.equals(traffic.beforeRequest(second,212,cfg).request().body(),second.body()),
            "pending take cannot reuse the previous token");
        traffic.afterResponse(211,first,firstResponse);
        BridgeHttp.Request changed=traffic.beforeRequest(second,202,cfg).request();
        ok(changed.path().equals("/next/fresh"),"stored token automatically updates URL");
        ok(changed.header("Authorization").equals("Bearer fresh"),"stored token automatically updates header");
        ok(changed.text().equals("{\"token\":\"fresh\"}"),"stored token automatically updates body");

        WorkflowTokenRules.Scope encryptedTake=new WorkflowTokenRules.Scope("https","api.example.com","443","/api/test",
            "\\\"token\\\":\\\"([^\\\"]+)\\\"","RESPONSE_BODY_REGEX","","",1,"");
        WorkflowTokenRules.Scope encryptedUpdate=new WorkflowTokenRules.Scope("https","api.example.com","443","/api/test",
            "\\\"token\\\":\\\"([^\\\"]+)\\\"","","BODY_REGEX","",1,"");
        WorkflowTokenRules.Token encryptedToken=new WorkflowTokenRules.Token("encrypted-token","Encrypted Token","encryptedToken",true,
            "default","default",List.of(encryptedTake),List.of(encryptedUpdate));
        runtime.configure(List.of(encryptedToken),true);
        BridgeHttp.Request encryptedFirst=AdversarialRegressionTest.encryptedRequest(Location.JSON_FIELD,"{\"seed\":true}",codec);
        BridgeHttp.Response encryptedResponse=AdversarialRegressionTest.response(codec.encrypt("{\"token\":\"secret\"}"));
        traffic.beforeRequest(encryptedFirst,203,cfg);
        ok(traffic.afterResponse(203,encryptedFirst,encryptedResponse).takes()==1,"encrypted response is decrypted before automatic take");
        BridgeHttp.Request encryptedSecond=AdversarialRegressionTest.encryptedRequest(Location.JSON_FIELD,"{\"token\":\"old\",\"keep\":1}",codec);
        BridgeHttp.Request encryptedChanged=traffic.beforeRequest(encryptedSecond,204,cfg).request();
        String encryptedPlain=codec.decrypt(CryptoEnvelope.selected(encryptedChanged.text(),Location.JSON_FIELD,"/data"));
        ok(encryptedPlain.equals("{\"token\":\"secret\",\"keep\":1}"),"automatic update re-encrypts only the configured envelope");
        runtime.reset(encryptedToken.id());
        BridgeHttp.Request afterReset=traffic.beforeRequest(encryptedSecond,205,cfg).request();
        ok(Arrays.equals(afterReset.body(),encryptedSecond.body()),"reset prevents reuse of the stored token");
        traffic.beforeRequest(encryptedFirst,206,cfg);
        runtime.reset(encryptedToken.id());
        traffic.afterResponse(206,encryptedFirst,encryptedResponse);
        ok(runtime.current().isEmpty(),"response started before reset cannot restore Current");

        WorkflowTokenRules.Scope updateA=new WorkflowTokenRules.Scope("https","api.example.com","443","/next-a",
            "\\\"token\\\":\\\"([^\\\"]+)\\\"","","BODY_REGEX","",1,"");
        WorkflowTokenRules.Scope updateB=new WorkflowTokenRules.Scope("https","api.example.com","443","/next-b",
            "\\\"token\\\":\\\"([^\\\"]+)\\\"","","BODY_REGEX","",1,"");
        WorkflowTokenRules.Token tokenA=new WorkflowTokenRules.Token("token-a","Token A","tokenA",true,
            WorkflowTokenRules.NONE,WorkflowTokenRules.NONE,List.of(take),List.of(updateA));
        WorkflowTokenRules.Token tokenB=new WorkflowTokenRules.Token("token-b","Token B","tokenB",true,
            WorkflowTokenRules.NONE,WorkflowTokenRules.NONE,List.of(take),List.of(updateB));
        runtime.configure(List.of(tokenA,tokenB),true);
        traffic.beforeRequest(first,207,cfg);traffic.afterResponse(207,first,firstResponse);
        runtime.reset(tokenA.id());
        ok(!runtime.current().containsKey(tokenA.id())&&runtime.current().get(tokenB.id()).equals("fresh"),
            "reset removes only the selected Current value");
        BridgeHttp.Request nextB=AdversarialRegressionTest.request("/next-b","{\"token\":\"old\"}");
        ok(traffic.beforeRequest(nextB,208,cfg).request().text().equals("{\"token\":\"fresh\"}"),
            "reset keeps other token values usable");
        runtime.configure(List.of(tokenA,tokenB),true);
        ok(runtime.current().isEmpty()&&Arrays.equals(traffic.beforeRequest(nextB,209,cfg).request().body(),nextB.body()),
            "reapplying settings clears both displayed and usable values");

        java.util.concurrent.atomic.AtomicLong clock=new java.util.concurrent.atomic.AtomicLong(1_000L);
        WorkflowRuntime expiringRuntime=new WorkflowRuntime();expiringRuntime.configure(List.of(tokenA),true);
        WorkflowTrafficRuntime expiringTraffic=new WorkflowTrafficRuntime(expiringRuntime,clock::get);
        expiringTraffic.beforeRequest(first,210,cfg);clock.addAndGet(600_000_000_001L);
        ok(expiringTraffic.afterResponse(210,first,firstResponse).takes()==0&&expiringRuntime.current().isEmpty(),
            "expired pending response cannot publish a token");
        String generated=WorkflowSelection.expression("prefix-token-suffix",7,12);
        ok(generated.contains(".*?")&&!generated.contains("8192"),"selection regex uses a readable wildcard");
        ok(WorkflowSelection.unique(generated,"prefix-token-suffix","token"),"wildcard selection still captures only the selected value");
        engine.close();
        System.out.println("PASS: "+checks+" lean-feature assertions");
    }
}
