package com.example.burpaes;
import java.util.List;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import static com.example.burpaes.PayloadTransform.Location.*;
/** A native Scanner probe (no extension metadata) that cannot be encrypted is
 *  forwarded UNCHANGED so the insertion point is still diagnosed, while the same
 *  mutation from a non-Scanner tool, and any staged-plaintext probe, stay blocked.
 *  The forwarded probe must never contain the user's plaintext secret. */
public final class ScannerNativePassThroughRegressionTest {
    static int checks;
    static void ok(boolean b,String why){checks++;if(!b)throw new AssertionError(why);}
    static String enc(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    public static void main(String[] args){
        AesCodec codec=AdversarialRegressionTest.codec();
        BridgeRule api=new BridgeRule(true,"test.sample.com","https","443","GET","^/test$",
            QUERY_PARAM,"REQ_PARAM",NONE,"","default","default");
        BridgeEngine e=new BridgeEngine();e.apply(new BridgeConfig(codec,List.of(api)));
        String json="{\"GROUP_ID\":\"CH2612\"}";
        String cipher=enc(codec.encrypt(json));
        BridgeHttp.Request base=new BridgeHttp.Request("test.sample.com",443,true,"GET",
            "/test?before=1&REQ_PARAM="+cipher+"&after=2",
            List.of(new BridgeHttp.Header("Host","test.sample.com")),new byte[0]);

        // Sanity: an untouched native request with a cipher-shaped field is processed.
        BridgeEngine.Outgoing clean=e.outgoing(base,1,false,true,true);
        ok(!clean.blocked(),"cipher-shaped native request is processed: "+clean.error());

        // 1) Scanner REMOVES the target parameter: forward unchanged, do not drop.
        BridgeHttp.Request removed=base.withPath("/test?before=1&after=2");
        BridgeEngine.Outgoing removedOut=e.outgoing(removed,2,false,true,true);
        ok(!removedOut.blocked(),"native scanner param removal is forwarded, not dropped: "+removedOut.error());
        ok(removedOut.request()==removed,"removed probe forwarded byte-identical");
        ok(!removedOut.request().query().contains("CH2612"),"no plaintext secret in forwarded removal probe");

        // 2) Scanner RENAMES the target parameter (keeps the ciphertext value).
        BridgeHttp.Request renamed=base.withPath("/test?before=1&GONE="+cipher+"&after=2");
        BridgeEngine.Outgoing renamedOut=e.outgoing(renamed,3,false,true,true);
        ok(!renamedOut.blocked(),"native scanner param rename is forwarded: "+renamedOut.error());
        ok(renamedOut.request()==renamed,"renamed probe forwarded byte-identical");
        ok(!renamedOut.request().query().contains("CH2612"),"rename probe carries ciphertext, not plaintext");

        // 3) Scanner DUPLICATES the target parameter name (ambiguous value).
        BridgeHttp.Request dup=base.withPath("/test?before=1&REQ_PARAM="+cipher+"&REQ_PARAM="+cipher+"&after=2");
        BridgeEngine.Outgoing dupOut=e.outgoing(dup,4,false,true,true);
        ok(!dupOut.blocked(),"native scanner duplicate param is forwarded: "+dupOut.error());
        ok(dupOut.request()==dup,"duplicate probe forwarded byte-identical");

        // 4) The SAME removal from non-Scanner tools stays strictly blocked
        //    (fail-open is scanner-only; manual tools must not silently forward).
        ok(e.outgoing(removed,5,false,true,false).blocked(),"non-scanner (Repeater) removal stays blocked");
        ok(e.outgoing(removed,6,true,true,false).blocked(),"proxy removal stays blocked");

        // 5) A STAGE-bearing scanner probe with an ambiguous target is NOT passed
        //    through: its body is plaintext template and must fail closed.
        BridgeEngine.Stage staged=e.prepareIntruder(base,"/GROUP_ID");
        BridgeHttp.Request ambiguous=staged.request().withPath("/test?before=9&missing=overwritten&after=9");
        ok(e.outgoing(ambiguous,7,false,true,true).blocked(),"staged (plaintext) ambiguous scanner probe fails closed");
        // And the staged probe never passes the plaintext template through.
        BridgeEngine.Outgoing ambiguousOut=e.outgoing(ambiguous,8,false,true,true);
        ok(ambiguousOut.request()==null,"blocked staged probe yields no forwarded request");

        // 6) No flight is recorded for a forwarded native probe, so its response
        //    passes through untouched (Scanner sees the real server answer).
        ok(!e.hasFlight(2),"forwarded removal probe records no flight");
        ok(!e.hasFlight(3),"forwarded rename probe records no flight");

        System.out.println("PASS scanner native pass-through: "+checks+" checks");
    }
}
