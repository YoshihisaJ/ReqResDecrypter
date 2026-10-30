package com.example.burpaes;

import java.nio.charset.StandardCharsets;
import java.net.URLEncoder;
import java.util.*;
import static com.example.burpaes.PayloadTransform.Location.*;

/** Regression for GET /test?REQ_PARAM=<IV.CIPHER> carrying encrypted JSON. */
public final class QueryIntruderRegressionTest {
    static int checks;
    static void ok(boolean b,String why){ checks++;if(!b)throw new AssertionError(why); }
    static String url(String raw){return URLEncoder.encode(raw,StandardCharsets.UTF_8).replace("+","%20");}
    static BridgeHttp.Request inject(BridgeEngine.Stage stage,int slot,String encodedPayload){
        BridgeEngine.Slot p=stage.slots().get(slot);
        if(stage.slotsInPath()){
            String path=stage.request().path();
            return stage.request().withPath(path.substring(0,p.startByte())+encodedPayload+path.substring(p.endByte()));
        }
        String text=stage.request().text();
        return stage.request().withText(text.substring(0,p.startByte())+encodedPayload+text.substring(p.endByte()));
    }
    public static void main(String[] args){
        AesCodec c=AdversarialRegressionTest.codec();
        BridgeRule rule=new BridgeRule(true,"test.sample.com","https","443","GET","^/test$",QUERY_PARAM,"REQ_PARAM",NONE,"","default","default");
        BridgeEngine engine=new BridgeEngine(); engine.apply(new BridgeConfig(c,List.of(rule)));
        String plaintext="{\"GROUP_ID\":\"CH2612\"}";
        BridgeHttp.Request original=new BridgeHttp.Request("test.sample.com",443,true,"GET",
            "/test?before=1&REQ_PARAM="+url(c.encrypt(plaintext))+"&after=2",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),new BridgeHttp.Header("Accept","application/json")),new byte[0]);
        BridgeEngine.Stage stage=engine.prepareIntruder(original,"/GROUP_ID");
        ok(stage.slotsInPath(),"GET/query payload must be in the URL");
        ok(stage.request().bodySize()==0,"GET body stays empty");
        ok(stage.request().path().equals("/test?before=1&REQ_PARAM="+url(plaintext)+"&after=2"),"URL contains URL-encoded plaintext JSON in correct field");
        ok(stage.request().header("Content-Type")==null,"GET must not acquire application/json header");
        ok(stage.slots().size()==1,"one insertion point for GROUP_ID");
        BridgeEngine.Slot slot=stage.slots().get(0);
        ok(stage.request().path().substring(slot.startByte(),slot.endByte()).equals("CH2612"),"range covers the JSON value in URI");
        byte[] requestLine=stage.request().bytes();
        int pathOffset=PlainIntruderTemplate.findPathOffset(requestLine,stage.request().path());
        ok(new String(requestLine,pathOffset+slot.startByte(),slot.endByte()-slot.startByte(),StandardCharsets.ISO_8859_1).equals("CH2612"),"range maps to serialized HTTP request line");
        BridgeEngine.Outgoing unchanged=engine.outgoing(stage.request(),200,false);
        ok(!unchanged.blocked(),"baseline query staged request can send: "+unchanged.error());
        ok(unchanged.request().bodySize()==0 && unchanged.request().header(BridgeEngine.STAGE)==null,"wire has empty body and no private header");
        ok(CryptoEnvelope.requestPlain(unchanged.request(),rule,c).equals(plaintext),"baseline JSON roundtrips");
        String injected="' OR '1'='1 & plus+ 日本語\"";
        BridgeHttp.Request attack=inject(stage,0,url(injected)).withHeader("Cookie","sid=new");
        BridgeEngine.Outgoing out=engine.outgoing(attack,201,false);
        ok(!out.blocked(),"URL-encoded payload accepted: "+out.error());
        ok(out.request().method().equals("GET")&&out.request().bodySize()==0,"GET remains GET without body");
        ok(out.request().header("Content-Type")==null && out.request().header(BridgeEngine.STAGE)==null,"no spurious HTTP header");
        ok(out.request().header("Cookie").equals("sid=new"),"Intruder cookie update retained");
        ok(out.request().query().contains("before=1")&&out.request().query().endsWith("after=2"),"unrelated query parameters retained");
        ok(!out.request().path().contains("CH2612")&&!out.request().path().contains("CRYPTOBRIDGE_PLAINTEXT"),"plaintext not sent in query");
        String result=CryptoEnvelope.requestPlain(out.request(),rule,c);
        ok(MiniJson.at(MiniJson.parse(result),"/GROUP_ID").equals(injected),"arbitrary payload arrives inside re-encrypted JSON");
        ok(engine.outgoing(inject(stage,0,"abc+def"),202,false).blocked(),"unencoded '+' must not be silently converted to a space");
        ok(engine.outgoing(inject(stage,0,"abc&other=1"),203,false).blocked(),"raw '&' injection into outer query must be blocked");
        ok(engine.outgoing(stage.request().withText(plaintext),204,false).blocked(),"body tampering while attacking GET is blocked");
        ok(engine.outgoing(stage.request().withPath(stage.request().path().replace("REQ_PARAM=","other=")),205,false).blocked(),"target field rename blocked");
        ok(engine.outgoing(stage.request().withPath(stage.request().path().replace(url(plaintext),"__CRYPTOBRIDGE_PLAINTEXT__")).withText(plaintext),206,false).blocked(),"old broken marker/body staging blocked");
        // Multiple payload positions remain stable even after percent-encoding the surrounding JSON.
        BridgeHttp.Request two=original.withPath("/test?REQ_PARAM="+url(c.encrypt("{\"GROUP_ID\":\"CH2612\",\"text\":\"日本語\"}")));
        BridgeEngine.Stage multi=engine.prepareIntruder(two,"*");
        ok(multi.slotsInPath()&&multi.slots().size()==2,"two independently addressable URL insertion positions");
        for(var item:multi.slots())ok(item.startByte()<item.endByte(),"nonempty URL slot");
        // x-www-form-urlencoded request body stays in its original location, too.
        BridgeRule formRule=new BridgeRule(true,"test.sample.com","https","443","POST","^/submit$",FORM_FIELD,"REQ_PARAM",NONE,"","default","default");
        engine.apply(new BridgeConfig(c,List.of(formRule)));
        BridgeHttp.Request form=new BridgeHttp.Request("test.sample.com",443,true,"POST","/submit",
            List.of(new BridgeHttp.Header("Host","test.sample.com"),new BridgeHttp.Header("Content-Type","application/x-www-form-urlencoded")),
            BridgeHttp.utf8("a=1&REQ_PARAM="+url(c.encrypt(plaintext))+"&b=2"));
        BridgeEngine.Stage formStage=engine.prepareIntruder(form,"/GROUP_ID");
        ok(!formStage.slotsInPath()&&formStage.request().path().equals("/submit"),"form request path unchanged");
        ok(formStage.request().text().equals("a=1&REQ_PARAM="+url(plaintext)+"&b=2"),"form envelope kept, JSON not moved to standalone body");
        var formSend=engine.outgoing(inject(formStage,0,url("changed")),301,false);
        ok(!formSend.blocked(),"form payload encrypted");
        ok(MiniJson.at(MiniJson.parse(CryptoEnvelope.requestPlain(formSend.request(),formRule,c)),"/GROUP_ID").equals("changed"),"form payload decoded");
        engine.apply(null);
        ok(engine.outgoing(stage.request(),302,false).blocked(),"staged query cannot send after disabling");
        System.out.println("PASS: "+checks+" QUERY_PARAM / FORM_FIELD regression assertions");
    }
}
