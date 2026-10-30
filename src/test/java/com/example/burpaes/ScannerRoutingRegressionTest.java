package com.example.burpaes;

import java.util.List;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import static com.example.burpaes.PayloadTransform.Location.*;

/** Verify Scanner routing is independent of Intruder's fixed-target policy. */
public final class ScannerRoutingRegressionTest {
    private static int checks;
    private static void check(boolean b,String why) {checks++;if(!b)throw new AssertionError(why);}
    private static String encoded(String s) {return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    public static void main(String[] args) {
        AesCodec codec=AdversarialRegressionTest.codec();
        BridgeRule api=new BridgeRule(true,"test.sample.com","https","443","GET","^/test/.*",
            QUERY_PARAM,"REQ_PARAM",NONE,"","default","default");
        BridgeRule other=new BridgeRule(true,"test.sample.com","https","443","GET","^/other$",
            QUERY_PARAM,"different",NONE,"","default","default");
        BridgeConfig cfg=new BridgeConfig(codec,List.of(other,api));
        BridgeEngine e=new BridgeEngine(); e.apply(cfg);
        String json="{\"GROUP_ID\":\"CH2612\"}";
        BridgeHttp.Request source=new BridgeHttp.Request("test.sample.com",443,true,"GET",
            "/test/get?before=1&REQ_PARAM="+encoded(codec.encrypt(json))+"&after=2",
            List.of(new BridgeHttp.Header("Host","test.sample.com")),new byte[0]);
        BridgeEngine.Stage staged=e.prepareIntruder(source,"/GROUP_ID");
        // Intruder-defined Scanner positions stay bound to their original
        // crypto profile when Scanner fuzzes the request target.
        BridgeHttp.Request moved=staged.request().withPath("/not-matched?"+staged.request().query());
        BridgeEngine.Outgoing path=e.outgoing(moved,101,false,true,true);
        check(!path.blocked(),"scanner path probe uses its authenticated stage: "+path.error());
        check(CryptoEnvelope.requestPlain(path.request(),api,codec).equals(json),"path probe uses original encryption");
        // A different path rule does not replace the authenticated crypto profile.
        BridgeHttp.Request switched=staged.request().withPath("/other?"+staged.request().query());
        BridgeEngine.Outgoing switchedWire=e.outgoing(switched,102,false,true,true);
        check(!switchedWire.blocked(),"Scanner preserves original crypto profile after route fuzzing");
        check(CryptoEnvelope.requestPlain(switchedWire.request(),api,codec).equals(json),"different path did not change key/profile");
        // Native Scanner can delete the encrypted parameter. This is a valid missing-input probe.
        BridgeHttp.Request deleted=staged.request().withPath("/test/get?before=1&after=2");
        BridgeEngine.Outgoing removal=e.outgoing(deleted,103,false,true,true);
        check(!removal.blocked(),"confirmed parameter deletion is allowed: "+removal.error());
        check(removal.request().query().equals("before=1&after=2"),"unmodified parameters preserved");
        check(removal.request().header(BridgeEngine.STAGE)==null,"stage removed for deletion");
        BridgeHttp.Request mixedDelete=staged.request().withPath("/test/get?before=1&after=changed");
        check(e.outgoing(mixedDelete,107,false,true,true).blocked(),"multi-point deletion/change is ambiguous and blocked");
        check(removal.request().header(BridgeEngine.STAGE)==null,"token stripped from removed probe");
        // Renamed parameter containing the visible JSON MUST NOT leak in plaintext.
        String stagedValue=staged.request().query().split("REQ_PARAM=",2)[1].split("&",2)[0];
        BridgeHttp.Request renamed=staged.request().withPath("/test/get?before=1&renamed="+stagedValue+"&after=2");
        BridgeEngine.Outgoing renamedWire=e.outgoing(renamed,104,false,true,true);
        check(!renamedWire.blocked(),"unambiguously identified renamed JSON can be re-encrypted");
        check(!renamedWire.request().query().contains(stagedValue),"plaintext staged value not leaked in renamed query");
        check(renamedWire.request().header(BridgeEngine.STAGE)==null,"no stage header in renamed request");
        // Scanner can replace the *entire* renamed field with a payload, not just
        // a JSON leaf. Unchanged surrounding parameters make its boundary exact.
        BridgeHttp.Request renamedEntire=staged.request().withPath("/test/get?before=1&changed=aaa%26bbb&after=2");
        BridgeEngine.Outgoing whole=e.outgoing(renamedEntire,109,false,true,true);
        check(!whole.blocked(),"renamed whole-field payload is unambiguously anchored: "+whole.error());
        check(whole.request().query().contains("changed=")&&!whole.request().query().contains("aaa%26bbb"),"renamed ciphertext replaces payload");
        check(codec.decrypt(CryptoEnvelope.pairValue(whole.request().query(),"changed")).equals("aaa&bbb"),
            "renamed whole value encrypted");
        BridgeHttp.Request renamedAmbiguous=staged.request().withPath("/test/get?before=modified&changed=aaa%26bbb&after=2");
        check(e.outgoing(renamedAmbiguous,110,false,true,true).blocked(),"unknown multiple-field changes remain blocked");
        // Intruder continues to reject path mutation (no regression of strictness).
        check(e.outgoing(moved,105,false,true,false).blocked(),"Intruder fixed-target policy retained");
        check(e.outgoing(staged.request().withPath("//foreign.example?"+staged.request().query()),111,false,true,true).blocked(),
            "scanner cannot use absolute authority path");
        // Never alter transport host silently.
        BridgeHttp.Request foreign=new BridgeHttp.Request("test.sample.com.",443,true,"GET",
            staged.request().path(),staged.request().headers(),staged.request().body());
        check(e.outgoing(foreign,106,false,true,true).blocked(),"changed connection host refused");
        // Form parameter deletion must not move plaintext into an HTTP body.
        BridgeRule formRule=new BridgeRule(true,"test.sample.com","https","443","POST","^/form$",
            FORM_FIELD,"data",NONE,"","default","default");
        e.apply(new BridgeConfig(codec,List.of(formRule)));
        BridgeHttp.Request form=new BridgeHttp.Request("test.sample.com",443,true,"POST","/form",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),
                new BridgeHttp.Header("Content-Type","application/x-www-form-urlencoded")),
            BridgeHttp.utf8("before=1&data="+encoded(codec.encrypt(json))+"&after=2"));
        BridgeEngine.Stage stagedForm=e.prepareIntruder(form,"/GROUP_ID");
        BridgeHttp.Request formDeleted=stagedForm.request().withText("before=1&after=2");
        BridgeEngine.Outgoing formRemoval=e.outgoing(formDeleted,108,false,true,true);
        check(!formRemoval.blocked(),"form parameter deletion is safe: "+formRemoval.error());
        check(formRemoval.request().text().equals("before=1&after=2"),"no plaintext body or stray form fields");
        check(formRemoval.request().header(BridgeEngine.STAGE)==null,"form stage stripped");
        check(formRemoval.request().header("Content-Length")!=null,"form body framing maintained");
        // Removing the only protected field must not create an empty artificial
        // query/form parameter nor leave the Intruder stage header on the wire.
        BridgeHttp.Request only=new BridgeHttp.Request("test.sample.com",443,true,"POST","/form",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),new BridgeHttp.Header("Content-Type","application/x-www-form-urlencoded")),
            BridgeHttp.utf8("data="+encoded(codec.encrypt(json))));
        BridgeEngine.Stage onlyStage=e.prepareIntruder(only,"/GROUP_ID");
        BridgeEngine.Outgoing onlyRemoved=e.outgoing(onlyStage.request().withText(""),112,false,true,true);
        check(!onlyRemoved.blocked(),"single form field removed: "+onlyRemoved.error());
        check(onlyRemoved.request().text().isEmpty()&&onlyRemoved.request().header(BridgeEngine.STAGE)==null,
            "single form field removal forwards empty body without token");
        System.out.println("PASS scanner routing: "+checks+" checks");
    }
}
