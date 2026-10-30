package com.example.burpaes;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import static com.example.burpaes.PayloadTransform.Location;
/** Required features + negative assertions for removed side effects. */
public final class LeanRegressionTest {
    static int checks;
    static void ok(boolean x,String m){checks++;if(!x)throw new AssertionError(m);}
    public static void main(String[] args){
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
        engine.close();
        System.out.println("PASS: "+checks+" lean-feature assertions");
    }
}
