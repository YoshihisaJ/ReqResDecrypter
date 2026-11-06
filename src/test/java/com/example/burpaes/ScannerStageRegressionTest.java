package com.example.burpaes;
import java.util.List;
import static com.example.burpaes.PayloadTransform.Location.*;
/** A Scanner-generated encrypted payload must not depend on Repeater/Intruder sessions. */
public final class ScannerStageRegressionTest {
    static int checks;
    static void ok(boolean yes,String desc){checks++;if(!yes)throw new AssertionError(desc);}
    public static void main(String[] args){
        AesCodec codec=AdversarialRegressionTest.codec();
        BridgeRule r=AdversarialRegressionTest.fieldRule(JSON_FIELD,RAW_BODY);
        BridgeConfig cfg=new BridgeConfig(codec,List.of(r));
        BridgeEngine engine=new BridgeEngine();engine.apply(cfg);
        BridgeHttp.Request original=AdversarialRegressionTest.encryptedRequest(JSON_FIELD,"{\"GROUP_ID\":\"CH2612\"}",codec);
        // Scanner-owned requests must not create a session or contain an internal header.
        int before=engine.sessionCount();
        BridgeHttp.Request injected=engine.scannerEdit(original,cfg,r,"{\"GROUP_ID\":\"INJECT\"}");
        ok(engine.sessionCount()==before,"scanner injection does not allocate editable UI sessions");
        ok(injected.header(BridgeEngine.SEALED)==null&&injected.header(BridgeEngine.STAGE)==null,"scanner injection never contains a session header");
        ok(injected.host().equals(original.host())&&injected.header("Host").equals(original.header("Host")),"scanner injection keeps service and Host");
        ok(CryptoEnvelope.requestPlain(injected,r,codec).contains("INJECT"),"scanner injection encrypts intended plaintext");
        var outbound=engine.outgoing(injected,650,false,true,true);
        ok(!outbound.blocked(),"scanner sends generated request");
        ok(outbound.request().header(BridgeEngine.SEALED)==null,"scanner outbound has no internal header");
        // When an old Repeater base is cloned by Scanner after reapplying the same
        // settings, the encrypted content can be reused without that stale token.
        BridgeHttp.Request repeater=engine.edit(original,cfg,r,"{\"GROUP_ID\":\"EDITED\"}");
        ok(repeater.header(BridgeEngine.SEALED)!=null,"repeater still uses an edit session token");
        BridgeConfig reloaded=new BridgeConfig(codec,List.of(r));engine.apply(reloaded);
        // Repeater keeps the token in its tab, so resending must not need a new tab.
        var resent=engine.outgoing(repeater,651,false,true,false);
        ok(!resent.blocked()&&resent.request().header(BridgeEngine.SEALED)==null,"repeater recovers from a stale edit token");
        ok(CryptoEnvelope.requestPlain(resent.request(),r,codec).contains("EDITED"),"recovered repeater request stays encrypted");
        var plain=engine.outgoing(repeater.withText("{\"data\":\"typed-plain\"}"),6510,false,true,false);
        ok(!plain.blocked()&&codec.decrypt(CryptoEnvelope.selected(plain.request().text(),JSON_FIELD,"/data")).equals("typed-plain"),
            "plaintext behind a stale edit token is encrypted, never sent as-is");
        var fromIntruder=engine.outgoing(repeater,6511,false,false,false);
        ok(!fromIntruder.blocked()&&fromIntruder.request().header(BridgeEngine.SEALED)==null,"Intruder recovers ciphertext behind a stale edit token");
        var intruderPlain=engine.outgoing(repeater.withText("{\"data\":\"typed-plain\"}"),6515,false,false,false);
        ok(intruderPlain.blocked()&&intruderPlain.error().startsWith("CB-PLAIN"),"Intruder never sends plaintext behind a stale edit token");
        ok(engine.outgoing(repeater,6512,true,true,false).blocked(),"Proxy keeps blocking a stale edit token");
        ok(engine.outgoing(repeater.withPath("/unrelated"),6513,false,true,false).blocked(),"stale edit token outside the API rules stays blocked");
        BridgeEngine stopped=new BridgeEngine();stopped.apply(cfg);
        BridgeHttp.Request stoppedEdit=stopped.edit(original,cfg,r,"{\"GROUP_ID\":\"EDITED\"}");
        stopped.apply(null);
        ok(stopped.outgoing(stoppedEdit,6514,false,true,false).blocked(),"stale edit token stays blocked while stopped");
        var recovered=engine.outgoing(repeater,652,false,true,true);
        ok(!recovered.blocked(),"scanner can use an already-encrypted stale Repeater request");
        ok(recovered.request().header(BridgeEngine.SEALED)==null,"stale metadata stripped before wire");
        ok(CryptoEnvelope.requestPlain(recovered.request(),r,codec).contains("EDITED"),"recovered request remains encrypted");
        // An expired Intruder STAGE is plaintext and must never be passed to server.
        var intruder=engine.prepareIntruder(original,"/GROUP_ID");
        engine.apply(new BridgeConfig(codec,List.of(r)));
        ok(engine.outgoing(intruder.request(),653,false,true,true).blocked(),"stale Intruder plaintext session is still blocked");
        // Path fuzzing inside the same configured wildcard rule is a Scanner test,
        // not a change of the network service. Repeater/Intruder remain strict.
        BridgeRule broad=new BridgeRule(true,"api.example.com","https","443","POST","^/api/.*",
            JSON_FIELD,"/data",RAW_BODY,"","default","default");
        BridgeConfig broadConfig=new BridgeConfig(codec,List.of(broad));engine.apply(broadConfig);
        var prepared=engine.prepareIntruder(original,"/GROUP_ID");
        BridgeHttp.Request altered=prepared.request().withPath("/api/alternative");
        var scannerPath=engine.outgoing(altered,655,false,true,true);
        ok(!scannerPath.blocked(),"Scanner may vary URL path within same API rule");
        ok(scannerPath.request().path().equals("/api/alternative"),"Scanner path mutation is preserved");
        ok(CryptoEnvelope.requestPlain(scannerPath.request(),broad,codec).contains("CH2612"),"Scanner path mutation remains encrypted");
        ok(engine.outgoing(altered,656,false,true,false).blocked(),"Intruder remains strict about target path changes");
        var newPath=engine.outgoing(prepared.request().withPath("/outside"),657,false,true,true);
        ok(!newPath.blocked(),"Scanner may fuzz another path on the authenticated transport");
        ok(CryptoEnvelope.requestPlain(newPath.request(),broad,codec).contains("CH2612"),"fuzzed route still contains only ciphertext");
        ok(engine.outgoing(prepared.request().withHeader("Host","api.example.com."),658,false,true,true).error()==null,"Scanner Host-header probe preserves connection host");
        engine.apply(null);
        ok(engine.outgoing(repeater,654,false,true,true).blocked(),"stopped config cannot release sealed request");
        System.out.println("PASS scanner stage regression: "+checks+" checks");
    }
}
