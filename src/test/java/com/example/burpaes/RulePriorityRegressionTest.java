package com.example.burpaes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static com.example.burpaes.PayloadTransform.Location.*;

/** A rule's row position, not inferred regex specificity, decides the chosen profile. */
public final class RulePriorityRegressionTest {
    private static int checks;
    private static void ok(boolean value,String label){checks++;if(!value)throw new AssertionError(label);}
    private static BridgeRule rule(String regex,String profile){
        return new BridgeRule(true,"test.sample.com","https","443","GET",regex,
            QUERY_PARAM,"REQ_PARAM",RAW_BODY,"",profile,profile);
    }
    private static BridgeHttp.Request request(String path,String ciphertext){
        String encoded=URLEncoder.encode(ciphertext,StandardCharsets.UTF_8).replace("+","%20");
        return new BridgeHttp.Request("test.sample.com",443,true,"GET",path+"?REQ_PARAM="+encoded,
            List.of(new BridgeHttp.Header("Host","test.sample.com")),new byte[0]);
    }
    private static BridgeHttp.Response response(String ciphertext){
        return new BridgeHttp.Response(200,List.of(new BridgeHttp.Header("Content-Type","text/plain")),
            BridgeHttp.utf8(ciphertext));
    }
    private static void roundTrip(BridgeConfig cfg,String path,BridgeRule winner,AesCodec expected,int id){
        BridgeEngine engine=new BridgeEngine();
        engine.apply(cfg);
        ok(cfg.matching(request(path,"unused"))==winner,"first rule selected: "+path);
        String json="{\"GROUP_ID\":\"CH2612\"}";
        BridgeHttp.Request original=request(path,expected.encrypt(json));
        var sent=engine.outgoing(original,id,false);
        ok(!sent.blocked(),"encrypted request accepted: "+path+": "+sent.error());
        ok(sent.request()==original,"ciphertext preserved: "+path);
        ok(CryptoEnvelope.requestPlain(sent.request(),winner,expected).equals(json),"request decrypted with selected profile: "+path);
        var result=engine.incoming(response(expected.encrypt("response: "+path)),id);
        ok(result.error()==null,"response decrypted: "+path+": "+result.error());
        ok(result.response().text().equals("response: "+path),"response uses chosen rule: "+path);
        engine.close();
    }
    public static void main(String[] args){
        AesCodec common=AdversarialRegressionTest.codec();
        AesCodec submit=new AesCodec(AesCodec.Algorithm.AES_ECB_PKCS5,
            AdversarialRegressionTest.KEY,AesCodec.Format.HEX,"",AesCodec.Format.HEX,
            AesCodec.Encoding.HEX,"UTF-8");
        AesCodec result=new AesCodec(AesCodec.Algorithm.AES_CBC_PKCS5,
            "FFEEDDCCBBAA99887766554433221100",AesCodec.Format.HEX,AdversarialRegressionTest.IV,
            AesCodec.Format.HEX,AesCodec.Encoding.HEX_IV_DOT_CIPHER,"UTF-8");
        Map<String,AesCodec> codecs=Map.of("common",common,"submit",submit,"result",result);
        BridgeRule generic=rule("^/test/.*","common");
        BridgeRule submitRule=rule("^/test/submit$","submit");
        BridgeRule resultRule=rule("^/test/getResult$","result");

        BridgeConfig desired=new BridgeConfig(codecs,List.of(submitRule,resultRule,generic));
        roundTrip(desired,"/test/submit",submitRule,submit,100);
        roundTrip(desired,"/test/getResult",resultRule,result,101);
        roundTrip(desired,"/test/other",generic,common,102);
        roundTrip(desired,"/test/submitExtra",generic,common,103);
        ok(desired.matching(request("/other","unused"))==null,"unmatched path untouched");

        // A broad rule deliberately wins when placed above a more specific one.
        BridgeConfig broadFirst=new BridgeConfig(codecs,List.of(generic,submitRule,resultRule));
        roundTrip(broadFirst,"/test/submit",generic,common,104);
        roundTrip(broadFirst,"/test/getResult",generic,common,105);

        // Regex overlap, wildcard method and exact duplicate rows are defined by order, not rejected.
        BridgeRule methodWildcard=new BridgeRule(true,"test.sample.com","https","443","*","^/test/submit$",
            QUERY_PARAM,"REQ_PARAM",RAW_BODY,"","submit","submit");
        BridgeConfig conflict=new BridgeConfig(codecs,List.of(generic,methodWildcard));
        ok(conflict.matching(request("/test/submit","unused"))==generic,"overlapping conditions: first wins");
        BridgeConfig reverseConflict=new BridgeConfig(codecs,List.of(methodWildcard,generic));
        ok(reverseConflict.matching(request("/test/submit","unused"))==methodWildcard,"reversing order reverses priority");
        BridgeRule grouped=rule("^/test/(submit|getResult)$","submit");
        ok(new BridgeConfig(codecs,List.of(generic,grouped)).matching(request("/test/submit","unused"))==generic,"grouped regex respects row order");
        ok(new BridgeConfig(codecs,List.of(grouped,generic)).matching(request("/test/submit","unused"))==grouped,"grouped first selected");
        ok(new BridgeConfig(codecs,List.of(generic,generic)).matching(request("/test/other","unused"))==generic,"duplicate conditions use first row");
        BridgeRule disabled=new BridgeRule(false,"test.sample.com","https","443","GET","^/test/submit$",
            QUERY_PARAM,"REQ_PARAM",RAW_BODY,"","submit","submit");
        ok(new BridgeConfig(codecs,List.of(disabled,generic,submitRule)).matching(request("/test/submit","unused"))==generic,"disabled rule skipped");
        // Selected rule always owns both request and response crypto profiles.
        ok(desired.crypto(desired.matching(request("/test/submit","unused")),true)==submit,"request profile");
        ok(desired.crypto(desired.matching(request("/test/submit","unused")),false)==submit,"response profile");
        System.out.println("PASS: "+checks+" first-match rule assertions");
    }
}
