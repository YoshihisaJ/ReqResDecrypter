package com.example.burpaes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import static com.example.burpaes.PayloadTransform.Location.*;

/** Actual Scanner payload grammar including deliberately invalid percent escapes. */
public final class ScannerPercentRegressionTest {
    private static int count=0;
    private static void check(boolean okay, String why){count++;if(!okay)throw new AssertionError(why);}
    private static String url(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8).replace("+","%20");}
    private static BridgeHttp.Request initial(AesCodec codec){
        return new BridgeHttp.Request("test.sample.com",443,true,"GET",
            "/test?before=1&REQ_PARAM="+url(codec.encrypt("{\"GROUP_ID\":\"CH2612\"}"))+"&after=2",
            List.of(new BridgeHttp.Header("Host","test.sample.com")),new byte[0]);
    }
    private static String valueOf(BridgeHttp.Request request,AesCodec codec, String rawName){
        String q=request.query();
        String start=rawName+"=";
        int x=q.indexOf(start);check(x>=0,"field name must survive: "+rawName);
        int y=q.indexOf('&',x+start.length());
        String encCipher=q.substring(x+start.length(),y<0?q.length():y);
        String cipher=java.net.URLDecoder.decode(encCipher,StandardCharsets.UTF_8);
        return codec.decrypt(cipher);
    }
    public static void main(String[] args){
        AesCodec codec=AdversarialRegressionTest.codec();
        BridgeRule r=new BridgeRule(true,"test.sample.com","https","443","GET","^/test$",
            QUERY_PARAM,"REQ_PARAM",NONE,"","default","default");
        BridgeEngine e=new BridgeEngine();e.apply(new BridgeConfig(codec,List.of(r)));
        BridgeEngine.Stage stage=e.prepareIntruder(initial(codec),"/GROUP_ID");
        String q=stage.request().query();
        String[] cases={"x%{y}","x%", "x%2", "x%FF", "x%25{y}", "x%7B%22", "x+&t=1", "%E3%81%82", "x%GG"};
        check(PlainIntruderTemplate.decodeScannerEncoded("%7B%FF%7D").equals("{%FF}"),
            "keep malformed UTF-8 bytes literal, but decode valid neighbors");
        check(PlainIntruderTemplate.decodeScannerEncoded("%E3%81%82%GG").equals("あ%GG"),
            "UTF-8 percent decoding and invalid escape coexist");
        check(PlainIntruderTemplate.decodeScannerEncoded("a+b").equals("a+b"),
            "raw plus is not form-space in Scanner probe");

        for(int i=0;i<cases.length;i++){
            String probe=cases[i];
            BridgeHttp.Request attack=stage.request().withPath("/test?"+q.replace("CH2612",probe));
            BridgeEngine.Outgoing out=e.outgoing(attack,800+i,false,true,true);
            check(!out.blocked(),"malformed percent should be plaintext payload, not local network error: "+probe+" / "+out.error());
            check(out.request().header(BridgeEngine.STAGE)==null,"remove staging metadata");
            check(!out.request().query().contains("CH2612")&&!out.request().query().contains("x%{y}"),"wire must not leak plaintext");
            check(MiniJson.at(MiniJson.parse(valueOf(out.request(),codec,"REQ_PARAM")),"/GROUP_ID").equals(
               probe.equals("x%25{y}") ? "x%{y}" : probe.equals("x%7B%22") ? "x{\"" : probe.equals("%E3%81%82") ? "あ" : probe),
                "decrypted payload is preserved: "+probe);
        }
        // Scanner sometimes tests a *parameter name*, while the source JSON envelope remains intact.
        BridgeHttp.Request rename=stage.request().withPath("/test?"+q.replace("REQ_PARAM=","REQ_%{PARAM="));
        BridgeEngine.Outgoing renamed=e.outgoing(rename,820,false,true,true);
        check(!renamed.blocked(),"name-only fuzz should preserve ciphertext rather than drop: "+renamed.error());
        check(valueOf(renamed.request(),codec,"REQ_%{PARAM").equals("{\"GROUP_ID\":\"CH2612\"}"),"renamed field still encrypted");
        check(renamed.request().query().contains("before=1")&&renamed.request().query().contains("after=2"),"unrelated parameters retained");
        // A malformed escape in an unrelated parameter name must not break extraction of the target field.
        BridgeHttp.Request unrelated=stage.request().withPath("/test?"+q.replace("before=1","%{before=1"));
        BridgeEngine.Outgoing u=e.outgoing(unrelated,821,false,true,true);
        check(!u.blocked(),"malformed percent in unrelated name: "+u.error());
        check(valueOf(u.request(),codec,"REQ_PARAM").contains("CH2612"),"unrelated malformed name retains encrypted value");
        // Equivalent form-body staging must handle malformed-percent probes too.
        BridgeRule formRule=new BridgeRule(true,"test.sample.com","https","443","POST","^/form$",
            FORM_FIELD,"REQ_PARAM",NONE,"","default","default");
        BridgeEngine fe=new BridgeEngine();fe.apply(new BridgeConfig(codec,List.of(formRule)));
        BridgeHttp.Request form=new BridgeHttp.Request("test.sample.com",443,true,"POST","/form",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),
                    new BridgeHttp.Header("Content-Type","application/x-www-form-urlencoded")),
            BridgeHttp.utf8("before=1&REQ_PARAM="+url(codec.encrypt("{\"GROUP_ID\":\"CH2612\"}"))+"&after=2"));
        BridgeEngine.Stage formStage=fe.prepareIntruder(form,"/GROUP_ID");
        String formBody=formStage.request().text();
        var formAttack=formStage.request().withText(formBody.replace("CH2612","%{txt&foo=1"));
        var formOutgoing=fe.outgoing(formAttack,830,false,true,true);
        check(!formOutgoing.blocked(),"FORM_FIELD invalid-percent probe: "+formOutgoing.error());
        check(!formOutgoing.request().text().contains("%{txt")&&!formOutgoing.request().text().contains("CH2612"),"form plaintext cannot escape cipher field");
        check(MiniJson.at(MiniJson.parse(valueOf(formOutgoing.request().withPath("/test?"+formOutgoing.request().text()),codec,"REQ_PARAM")),"/GROUP_ID")
            .equals("%{txt&foo=1"),"form probe preserves exact payload");
        check(formOutgoing.request().header(BridgeEngine.STAGE)==null,"form stage header stripped");
        // No scanner target should be ambiguously identified among multiple fields.
        BridgeHttp.Request duplicate=stage.request().withPath("/test?"+q+"&OTHER="+stage.template().encodedForParameter().value());
        var duplicateOut=e.outgoing(duplicate,831,false,true,true);
        check(!duplicateOut.blocked(),"original-name target remains identifiable even if other field has the same value");
        // A completely replaced name+value is still attributable if the
        // surrounding parameters are byte-identical on both sides.
        BridgeHttp.Request unknown=stage.request().withPath("/test?before=1&missing=totally-overwritten&after=2");
        BridgeEngine.Outgoing replaced=e.outgoing(unknown,822,false,true,true);
        check(!replaced.blocked(),"fully replaced field is anchored by unchanged neighbours: "+replaced.error());
        check(valueOf(replaced.request(),codec,"missing").equals("totally-overwritten"),"whole replacement remains encrypted");
        BridgeHttp.Request uncertain=stage.request().withPath("/test?before=2&missing=totally-overwritten&after=2");
        check(e.outgoing(uncertain,824,false,true,true).blocked(),"multiple changed fields remain ambiguous");
        // Strict Intruder is intentionally unaffected.
        check(e.outgoing(rename,823,false,true,false).blocked(),"Intruder still requires original parameter name");
        System.out.println("PASS Scanner malformed percent/field-name regression: "+count+" checks");
    }
}
