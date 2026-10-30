package com.example.burpaes;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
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
        WorkflowRuntime runtime=new WorkflowRuntime();AtomicReference<WorkflowRuntime.Activity> activity=new AtomicReference<>();
        runtime.setActivityListener(activity::set);
        ok(activity.get().calls()==0&&activity.get().display().contains("未実行"),"session action starts visibly uncalled");
        runtime.actionObserved(3);
        ok(activity.get().calls()==1&&activity.get().macroResults()==3,"session action invocation and macro count are visible");
        runtime.actionObserved(0);
        ok(activity.get().calls()==2&&activity.get().macroResults()==0,"empty macro result is visible without relying on logs");
        WorkflowTokenRules.Scope take=new WorkflowTokenRules.Scope("https","api.example.com","443","/one",
            "\\\"token\\\":\\\"([^\\\"]+)\\\"","RESPONSE_BODY_REGEX","","",1,"");
        List<WorkflowTokenRules.Scope> updates=List.of(
            new WorkflowTokenRules.Scope("https","api.example.com","443","/next/*","/next/(old)","","PATH_REGEX","",1,""),
            new WorkflowTokenRules.Scope("https","api.example.com","443","/next/*","Bearer (old)","","HEADER_REGEX","Authorization",1,""),
            new WorkflowTokenRules.Scope("https","api.example.com","443","/next/*","\\\"token\\\":\\\"([^\\\"]+)\\\"","","BODY_REGEX","",1,""));
        WorkflowTokenRules.Token token=new WorkflowTokenRules.Token("macro-token","Macro Token","macroToken",true,
            WorkflowTokenRules.NONE,WorkflowTokenRules.NONE,List.of(take),updates);
        runtime.configure(List.of(token),true);MacroWorkflowRuntime macro=new MacroWorkflowRuntime(runtime);
        BridgeHttp.Request first=AdversarialRegressionTest.request("/one","{}");
        BridgeHttp.Response firstResponse=new BridgeHttp.Response(200,List.of(new BridgeHttp.Header("Content-Type","application/json")),
            BridgeHttp.utf8("{\"token\":\"fresh\"}"));
        ok(macro.begin(cfg),"macro begin accepts active workflow");
        ok(macro.beforeRequest(first,201).active(),"first macro request binds to execution");
        ok(macro.afterResponse(201,first,firstResponse).takes()==1,"first macro response takes token");
        BridgeHttp.Request second=AdversarialRegressionTest.request("/next/old","{\"token\":\"old\"}")
            .withHeader("Authorization","Bearer old");
        BridgeHttp.Request changed=macro.beforeRequest(second,202).request();
        ok(changed.path().equals("/next/fresh"),"macro token updates URL");
        ok(changed.header("Authorization").equals("Bearer fresh"),"macro token updates header");
        ok(changed.text().equals("{\"token\":\"fresh\"}"),"macro token updates body");
        macro.finish();

        MacroWorkflowRuntime switched=new MacroWorkflowRuntime(runtime);Object correlation=new Object();
        ok(switched.begin(cfg,correlation),"macro begin accepts correlation identity");
        AtomicReference<BridgeHttp.Request> switchedRequest=new AtomicReference<>();
        Thread callbackThread=new Thread(()->{
            switched.beforeRequest(first,250,correlation);switched.afterResponse(250,first,firstResponse);
            switchedRequest.set(switched.beforeRequest(second,251,correlation).request());
        });callbackThread.start();callbackThread.join();
        ok(switchedRequest.get().text().contains("fresh"),"correlation identity survives callback thread switch");
        Thread finishThread=new Thread(()->switched.finish(correlation));finishThread.start();finishThread.join();

        MacroWorkflowRuntime concurrent=new MacroWorkflowRuntime(runtime);CountDownLatch ready=new CountDownLatch(2),go=new CountDownLatch(1);
        Map<String,String> observed=new ConcurrentHashMap<>();List<Thread> threads=new ArrayList<>();
        for(int i=0;i<2;i++){
            int serial=i;String value=i==0?"alpha":"beta";
            Thread thread=new Thread(()->{
                concurrent.begin(cfg);int id=300+serial;concurrent.beforeRequest(first,id);
                BridgeHttp.Response response=new BridgeHttp.Response(200,List.of(new BridgeHttp.Header("Content-Type","application/json")),
                    BridgeHttp.utf8("{\"token\":\""+value+"\"}"));
                concurrent.afterResponse(id,first,response);ready.countDown();
                try{go.await();}catch(InterruptedException interrupted){Thread.currentThread().interrupt();throw new RuntimeException(interrupted);}
                observed.put(value,concurrent.beforeRequest(second,400+serial).request().text());concurrent.finish();
            });threads.add(thread);thread.start();
        }
        ready.await();go.countDown();for(Thread thread:threads)thread.join();
        ok(observed.get("alpha").contains("alpha")&&!observed.get("alpha").contains("beta"),"parallel macro alpha stays isolated");
        ok(observed.get("beta").contains("beta")&&!observed.get("beta").contains("alpha"),"parallel macro beta stays isolated");
        engine.close();
        System.out.println("PASS: "+checks+" lean-feature assertions");
    }
}
