package com.example.burpaes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import static com.example.burpaes.PayloadTransform.Location.*;

/** Scanner inherits an Intruder plaintext template: preserve encrypted wire form. */
public final class ScannerStagedEnvelopeRegressionTest {
    private static int checks;
    private static void ok(boolean condition, String reason) {
        checks++;
        if (!condition) throw new AssertionError(reason);
    }
    private static String url(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
    private static BridgeHttp.Request mutate(BridgeHttp.Request source, String needle, String payload) {
        String path = source.path();
        ok(path.contains(needle), "expected staged payload in query");
        return source.withPath(path.replace(needle, payload));
    }
    public static void main(String[] args) {
        AesCodec codec=AdversarialRegressionTest.codec();
        String json="{\"GROUP_ID\":\"CH2612\"}";
        BridgeRule r = new BridgeRule(true,"test.sample.com","https","443","GET","^/test.*",
            QUERY_PARAM,"REQ_PARAM",NONE,"","default","default");
        BridgeConfig cfg=new BridgeConfig(codec,List.of(r));
        BridgeEngine e = new BridgeEngine(); e.apply(cfg);
        BridgeHttp.Request original=new BridgeHttp.Request("test.sample.com",443,true,"GET",
            "/test?before=1&REQ_PARAM="+url(codec.encrypt(json))+"&after=2",
            List.of(new BridgeHttp.Header("Host","test.sample.com")),new byte[0]);
        BridgeEngine.Stage staged=e.prepareIntruder(original,"/GROUP_ID");
        String payload="x&injected=1+plus";
        BridgeHttp.Request attack=mutate(staged.request(),"CH2612",payload);
        ok(e.outgoing(attack,100,false,true,false).blocked(),"Intruder still blocks unencoded delimiter");
        BridgeEngine.Outgoing scan=e.outgoing(attack,101,false,true,true);
        ok(!scan.blocked(),"Scanner must safely reassemble unencoded delimiter: "+scan.error());
        ok(!scan.request().query().contains("&injected=1"),"raw payload does not create additional wire query field");
        ok(scan.request().header(BridgeEngine.STAGE)==null,"staging header does not leave Burp");
        ok(CryptoEnvelope.requestPlain(scan.request(),r,codec).equals("{\"GROUP_ID\":\""+payload+"\"}"),"server receives intended JSON payload after decryption");
        ok(scan.request().query().contains("before=1")&&scan.request().query().endsWith("after=2"),"unrelated outer parameters preserved");
        ok(scan.request().host().equals("test.sample.com")&&"test.sample.com".equals(scan.request().header("Host")),"no dot appended to transport or Host");
        BridgeHttp.Request changedMethod=attack.withPath("/test/submit"+attack.path().substring(attack.path().indexOf('?')));
        changedMethod=new BridgeHttp.Request(changedMethod.host(),changedMethod.port(),changedMethod.secure(),"POST",changedMethod.path(),changedMethod.headers(),changedMethod.body());
        BridgeEngine.Outgoing method=e.outgoing(changedMethod,102,false,true,true);
        ok(!method.blocked(),"Scanner changed HTTP method and path within same rule: "+method.error());
        ok(method.request().method().equals("POST")&&method.request().pathOnly().equals("/test/submit"),"Scanner method and path remain intact");
        ok(CryptoEnvelope.requestPlain(method.request(),r,codec).contains(payload),"method probe encrypted at the original field");
        BridgeHttp.Request newHost=new BridgeHttp.Request("test.sample.com.",443,true,"GET",attack.path(),attack.headers(),attack.body());
        ok(e.outgoing(newHost,103,false,true,true).blocked(),"host-changing request is not redirected silently");
        BridgeEngine.Outgoing routeProbe=e.outgoing(attack.withPath("/outside"+attack.path().substring(attack.path().indexOf('?'))),104,false,true,true);
        ok(!routeProbe.blocked(),"Scanner path mutation retains stage-bound encryption: "+routeProbe.error());
        ok(CryptoEnvelope.requestPlain(routeProbe.request(),r,codec).contains(payload),"path probe ciphertext remains encrypted");
        // Same issue can appear in a form field on a POST request.
        BridgeRule formRule=new BridgeRule(true,"test.sample.com","https","443","POST","^/form$",
            FORM_FIELD,"data",NONE,"","default","default");
        e.apply(new BridgeConfig(codec,List.of(formRule)));
        BridgeHttp.Request form=new BridgeHttp.Request("test.sample.com",443,true,"POST","/form",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),new BridgeHttp.Header("Content-Type","application/x-www-form-urlencoded")),
            BridgeHttp.utf8("before=1&data="+url(codec.encrypt(json))+"&after=2"));
        BridgeEngine.Stage formStage=e.prepareIntruder(form,"/GROUP_ID");
        BridgeHttp.Request formAttack=formStage.request().withText(formStage.request().text().replace("CH2612",payload));
        ok(e.outgoing(formAttack,105,false,true,false).blocked(),"Intruder form validation remains strict");
        BridgeEngine.Outgoing formScan=e.outgoing(formAttack,106,false,true,true);
        ok(!formScan.blocked(),"Scanner form payload safe reassembly: "+formScan.error());
        ok(!formScan.request().text().contains("&injected=1"),"raw form payload does not create additional field");
        ok(CryptoEnvelope.requestPlain(formScan.request(),formRule,codec).contains(payload),"form payload delivered within encrypted JSON");
        System.out.println("PASS scanner staged envelopes: "+checks+" checks");
    }
}
