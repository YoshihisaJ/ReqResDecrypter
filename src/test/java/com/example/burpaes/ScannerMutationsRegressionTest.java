package com.example.burpaes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import static com.example.burpaes.PayloadTransform.Location.*;

/** Realistic Scanner mutation cases without changing any UI or configuration. */
public final class ScannerMutationsRegressionTest {
    private static int tests;
    private static void check(boolean b,String desc){tests++;if(!b)throw new AssertionError(desc);}
    private static String url(String value){return URLEncoder.encode(value,StandardCharsets.UTF_8).replace("+","%20");}
    private static BridgeHttp.Request patch(BridgeHttp.Request r,String old,String replacement){
        check(r.path().contains(old),"expected needle "+old);return r.withPath(r.path().replace(old,replacement));
    }
    private static void delivered(BridgeEngine engine,BridgeRule r,AesCodec c,BridgeHttp.Request request,int id,String needle){
        var result=engine.outgoing(request,id,false,true,true);
        check(!result.blocked(),"Scanner mutation should not drop: "+result.error());
        check(result.request().header(BridgeEngine.STAGE)==null,"internal header did not escape");
        check(CryptoEnvelope.requestPlain(result.request(),r,c).contains(needle),"expected decrypted JSON value: "+needle);
        check(result.request().host().equals("test.sample.com"),"transport host unchanged");
        check(!result.request().host().endsWith("."),"extension must never add a DNS trailing dot");
    }
    public static void main(String[] args){
        AesCodec c=AdversarialRegressionTest.codec();
        BridgeRule rule=new BridgeRule(true,"test.sample.com","https","443","GET","^/test.*",QUERY_PARAM,"REQ_PARAM",NONE,"","default","default");
        BridgeEngine engine=new BridgeEngine();engine.apply(new BridgeConfig(c,List.of(rule)));
        BridgeHttp.Request original=new BridgeHttp.Request("test.sample.com",443,true,"GET",
            "/test?before=1&REQ_PARAM="+url(c.encrypt("{\"GROUP_ID\":\"CH2612\",\"note\":\"ok\"}"))+"&after=2",
            List.of(new BridgeHttp.Header("Host","test.sample.com")),new byte[0]);
        BridgeEngine.Stage stage=engine.prepareIntruder(original,"*");
        check(stage.slotsInPath()&&stage.slots().size()==2,"two URL positions");
        delivered(engine,rule,c,patch(stage.request(),"before=1","before=changed"),201,"CH2612");
        delivered(engine,rule,c,patch(stage.request(),"after=2","after=probe"),202,"CH2612");
        delivered(engine,rule,c,stage.request().withPath(stage.request().path()+"&new=param"),203,"CH2612");
        delivered(engine,rule,c,patch(stage.request(),"CH2612","\"},\"b\":\"value&x=+"),204,"value&x=+");
        delivered(engine,rule,c,patch(stage.request(),"ok","x&test=5+z"),205,"x&test=5+z");
        BridgeHttp.Request header=stage.request().withHeader("Host","test.sample.com.");
        var hdr=engine.outgoing(header,206,false,true,true);
        check(!hdr.blocked(),"host-header probe must be forwarded as Scanner intended: "+hdr.error());
        check(hdr.request().host().equals("test.sample.com"),"Host probe must not alter connection service");
        check(hdr.request().header("Host").equals("test.sample.com."),"Host probe must preserve fuzzed Host header");
        var renamed=engine.outgoing(patch(stage.request(),"REQ_PARAM=","OTHER="),207,false,true,true);
        check(!renamed.blocked(),"Scanner may test the encrypted field NAME when stage identifies the value: "+renamed.error());
        check(!renamed.request().query().contains("CH2612"),"renamed field never leaks plaintext");
        String cvalue=renamed.request().query().split("OTHER=",2)[1].split("&",2)[0];
        check(c.decrypt(java.net.URLDecoder.decode(cvalue,StandardCharsets.UTF_8)).contains("CH2612"),"renamed Scanner field is still encrypted");
        // If Scanner changes HTTP method and unrelated query simultaneously it is still a single rule.
        var combined=patch(stage.request(),"before=1","before=3");
        combined=new BridgeHttp.Request(combined.host(),combined.port(),combined.secure(),"POST",combined.path(),combined.headers(),combined.body());
        delivered(engine,rule,c,combined,208,"CH2612");
        // A native Intruder attack keeps its original strict URL-encoding rules.
        check(engine.outgoing(patch(stage.request(),"CH2612","injected&other=1"),209,false,true,false).blocked(),"Intruder still rejects unencoded separators");
        // A form field with an unrelated attribute modified is also re-encrypted.
        BridgeRule form=new BridgeRule(true,"test.sample.com","https","443","POST","^/form$",FORM_FIELD,"REQ_PARAM",NONE,"","default","default");
        engine.apply(new BridgeConfig(c,List.of(form)));
        BridgeHttp.Request request=new BridgeHttp.Request("test.sample.com",443,true,"POST","/form",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),new BridgeHttp.Header("Content-Type","application/x-www-form-urlencoded")),
            BridgeHttp.utf8("before=1&REQ_PARAM="+url(c.encrypt("{\"GROUP_ID\":\"CH2612\"}"))+"&after=2"));
        BridgeEngine.Stage formStage=engine.prepareIntruder(request,"/GROUP_ID");
        var changedForm=formStage.request().withText(formStage.request().text().replace("after=2","after=99"));
        var output=engine.outgoing(changedForm,210,false,true,true);
        check(!output.blocked(),"Scanner on form nonencrypted parameter: "+output.error());
        check(output.request().text().endsWith("after=99"),"unrelated form parameter mutation survives");
        check(CryptoEnvelope.requestPlain(output.request(),form,c).contains("CH2612"),"form ciphertext is correct");
        check(output.request().header(BridgeEngine.STAGE)==null,"no stage header emitted");
        // JSON_FIELD requires a separate wire envelope; Scanner may inject JSON
        // delimiters into a string value without mutating the outer HTTP body.
        BridgeRule jsonRule=new BridgeRule(true,"test.sample.com","https","443","POST","^/json$",
            JSON_FIELD,"/data",NONE,"","default","default");
        engine.apply(new BridgeConfig(c,List.of(jsonRule)));
        BridgeHttp.Request jsonRequest=new BridgeHttp.Request("test.sample.com",443,true,"POST","/json",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),
                new BridgeHttp.Header("Content-Type","application/json")),
            BridgeHttp.utf8("{\"data\":\""+c.encrypt("{\"GROUP_ID\":\"CH2612\"}")+"\"}"));
        var jsonStage=engine.prepareIntruder(jsonRequest,"/GROUP_ID");
        var jsonChange=jsonStage.request().withText(jsonStage.request().text().replace("CH2612", "x\"},\"evil\":\"y"));
        var jsonScan=engine.outgoing(jsonChange,211,false,true,true);
        check(!jsonScan.blocked(),"Scanner JSON_FIELD delimiters are escaped: "+jsonScan.error());
        check(CryptoEnvelope.requestPlain(jsonScan.request(),jsonRule,c).contains("evil"),"JSON payload delivered inside ciphertext");
        check(jsonScan.request().header(BridgeEngine.STAGE)==null,"no internal stage header for JSON_FIELD");
        check(!jsonScan.request().text().contains("CH2612"),"plaintext no longer visible on the wire");
        System.out.println("PASS scanner mutation regression: "+tests+" checks");
    }
}
