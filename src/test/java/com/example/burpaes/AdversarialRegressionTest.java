package com.example.burpaes;
import java.util.*;
import java.nio.charset.*;
import java.util.concurrent.*;
import java.util.zip.*;
import java.io.*;
import static com.example.burpaes.PayloadTransform.Location;
/** Regression tests call the production cryptographic and transport state machine, not replacements. */
public final class AdversarialRegressionTest {
    static int assertions=0;
    static final String KEY="00112233445566778899AABBCCDDEEFF",IV="FFEEDDCCBBAA99887766554433221100";
    static void yes(boolean value,String message){assertions++;if(!value)throw new AssertionError(message);}
    static void reject(Runnable action,String message){assertions++;try{action.run();}catch(IllegalArgumentException e){return;}throw new AssertionError(message);}
    static AesCodec codec(){return codec(AesCodec.Algorithm.AES_CBC_PKCS7,AesCodec.Encoding.HEX_IV_DOT_CIPHER,"UTF-8");}
    static AesCodec codec(AesCodec.Algorithm a,AesCodec.Encoding en,String cs){return new AesCodec(a,KEY,AesCodec.Format.HEX,a==AesCodec.Algorithm.AES_GCM_NOPADDING?"":a==AesCodec.Algorithm.TRIPLEDES_CBC_PKCS7?IV.substring(0,16):IV,AesCodec.Format.HEX,en,cs);}
    static BridgeRule rule(Location req,Location res){return new BridgeRule(true,"api.example.com","https","443","POST","^/api/test$",req,"/data",res,"/data","default","default");}
    static BridgeRule fieldRule(Location req,Location res){return new BridgeRule(true,"api.example.com","https","443","POST","^/api/test$",req,req==Location.JSON_FIELD?"/data":"data",res,res==Location.JSON_FIELD?"/data":"data","default","default");}
    static BridgeHttp.Request request(String path,String body){return new BridgeHttp.Request("api.example.com",443,true,"POST",path,List.of(new BridgeHttp.Header("Host","api.example.com"),new BridgeHttp.Header("Content-Type","application/json"),new BridgeHttp.Header("Cookie","sid=old")),BridgeHttp.utf8(body));}
    static BridgeHttp.Request encryptedRequest(Location loc,String plain,AesCodec c){String cipher=c.encrypt(plain);return switch(loc){
        case RAW_BODY -> request("/api/test",cipher);
        case JSON_FIELD -> request("/api/test","{\"data\":\""+cipher+"\",\"other\":\"keep\"}");
        case FORM_FIELD -> request("/api/test","before=x%2fy&data="+java.net.URLEncoder.encode(cipher,StandardCharsets.UTF_8)+"&after=%2B").withHeader("Content-Type","application/x-www-form-urlencoded");
        case QUERY_PARAM -> request("/api/test?before=x%2fy&data="+java.net.URLEncoder.encode(cipher,StandardCharsets.UTF_8)+"&after=%2B","");
        default -> request("/api/test","");};}
    static BridgeHttp.Response response(String cipher){return new BridgeHttp.Response(200,List.of(new BridgeHttp.Header("Content-Type","text/plain")),BridgeHttp.utf8(cipher));}
    static String mutate(PlainIntruderTemplate t,int index,String value){var p=t.positions().get(index);byte[] b=BridgeHttp.utf8(t.visibleJson());return BridgeHttp.decode(Arrays.copyOfRange(b,0,p.startByte()))+value+BridgeHttp.decode(Arrays.copyOfRange(b,p.endByte(),b.length));}
    public static void main(String[] args)throws Exception {
        cryptoTests();intruderTests();engineTests();autoConversionTests();parserTests();additionalTests();
        System.out.println("PASS: "+assertions+" assertions (production engine / JCE)");
    }
    static void cryptoTests(){
        String plain="{\"GROUP_ID\":\"OS2701\",\"text\":\"日本語😀\\nテスト\"}";
        AesCodec c=codec();String shortCipher=c.encrypt("x"),longCipher=c.encrypt(plain.repeat(250));
        yes(c.decrypt(shortCipher).equals("x"),"short IV.cipher");yes(c.decrypt(longCipher).equals(plain.repeat(250)),"long contiguous IV.cipher");yes(longCipher.split("\\.").length==2,"IV.cipher has one dot");
        AesCodec otherIv=new AesCodec(KEY,AesCodec.Format.HEX,"00000000000000000000000000000000",AesCodec.Format.HEX,AesCodec.Encoding.HEX_IV_DOT_CIPHER);
        yes(otherIv.decrypt(shortCipher).equals("x"),"embedded IV overrides configured IV");
        for(AesCodec.Algorithm a:AesCodec.Algorithm.values()){
            for(AesCodec.Encoding en:AesCodec.Encoding.values()){
                boolean ivEnvelope=en==AesCodec.Encoding.HEX_IV_DOT_CIPHER||en==AesCodec.Encoding.HEX_CIPHER_DOT_IV;
                if(a.ivSize==0&&ivEnvelope||a==AesCodec.Algorithm.AES_GCM_NOPADDING&&!ivEnvelope||!a.blocks&&en==AesCodec.Encoding.HEX_DOT)continue;
                AesCodec x=codec(a,en,"UTF-8");String text=a.transformation.endsWith("NoPadding")&&a.blocks?"0123456789abcdef":plain;
                yes(x.decrypt(x.encrypt(text)).equals(text),"roundtrip "+a+" "+en);
            }
        }
        for(String cs:AesCodec.CHARSETS){String text=cs.equals("US-ASCII")||cs.equals("ISO-8859-1")||cs.equals("windows-1252")?"plain ASCII 123":"日本語テスト";AesCodec x=codec(AesCodec.Algorithm.AES_CBC_PKCS7,AesCodec.Encoding.HEX,cs);yes(x.decrypt(x.encrypt(text)).equals(text),"charset "+cs);}
        AesCodec cp932=codec(AesCodec.Algorithm.AES_CBC_PKCS7,AesCodec.Encoding.HEX_IV_DOT_CIPHER,"windows-31j");
        reject(()->codec().decrypt(cp932.encrypt("検索結果")),"invalid UTF8 must not substitute");reject(()->cp932.encrypt("😀"),"unmappable text rejected");
        for(boolean ecb:new boolean[]{false,true}){AesCodec a=codec(ecb?AesCodec.Algorithm.AES_ECB_PKCS5:AesCodec.Algorithm.AES_CBC_PKCS5,AesCodec.Encoding.HEX,"UTF-8");AesCodec b=codec(ecb?AesCodec.Algorithm.AES_ECB_PKCS7:AesCodec.Algorithm.AES_CBC_PKCS7,AesCodec.Encoding.HEX,"UTF-8");yes(a.encrypt(plain).equals(b.encrypt(plain)),"PKCS5 and 7 aliases");}
        AesCodec g=codec(AesCodec.Algorithm.AES_GCM_NOPADDING,AesCodec.Encoding.HEX_IV_DOT_CIPHER,"UTF-8");Set<String> nonces=new HashSet<>();
        for(int i=0;i<100;i++)yes(nonces.add(g.encrypt("same").split("\\.")[0]),"GCM nonce unique");String bad=g.encrypt(plain);String tamper=bad.substring(0,bad.length()-1)+(bad.endsWith("0")?"1":"0");reject(()->g.decrypt(tamper),"GCM tag verification");
        reject(()->codec(AesCodec.Algorithm.AES_CTR_NOPADDING,AesCodec.Encoding.HEX_DOT,"UTF-8"),"unsupported stream dotted framing rejected at config");
        for(AesCodec.Algorithm a:new AesCodec.Algorithm[]{AesCodec.Algorithm.AES_CBC_NOPADDING,AesCodec.Algorithm.AES_ECB_NOPADDING,AesCodec.Algorithm.AES_CTR_NOPADDING,AesCodec.Algorithm.AES_CFB_NOPADDING}){
            AesCodec x=codec(a,AesCodec.Encoding.HEX,"UTF-8");yes(x.decrypt(x.encrypt("")).isEmpty(),"empty no-padding "+a);
        }
        // NIST SP 800-38A, F.2.1, first AES-128 CBC block.
        AesCodec kat=new AesCodec(AesCodec.Algorithm.AES_CBC_NOPADDING,"2b7e151628aed2a6abf7158809cf4f3c",AesCodec.Format.HEX,"000102030405060708090a0b0c0d0e0f",AesCodec.Format.HEX,AesCodec.Encoding.HEX,"ISO-8859-1");
        String bytes=new String(HexFormat.of().parseHex("6bc1bee22e409f96e93d7e117393172a"),StandardCharsets.ISO_8859_1);
        yes(kat.encrypt(bytes).equals("7649ABAC8119B246CEE98E9B12E9197D"),"NIST known-answer CBC");
    }
    static void intruderTests(){
        for(String original:List.of("{\"GROUP_ID\":\"OS2701\"}","{\"a\":\"x\",\"path\":\"C:\\\\Windows\\\\Temp\",\"line\":\"a\\nb\"}","{\"日本語\":\"テスト😀\",\"q\":\"\\\"\",\"n\":123,\"b\":false}")){
            PlainIntruderTemplate t=PlainIntruderTemplate.prepare(original,"*");yes(MiniJson.stringify(MiniJson.parse(t.reassemble(t.visibleJson()))).equals(MiniJson.stringify(MiniJson.parse(original))),"untouched escaped values preserved");
            String payload="\"' OR '1'='1\n\\&=日本語";String attacked=mutate(t,0,payload);Object result=MiniJson.parse(t.reassemble(attacked));yes(MiniJson.at(result,t.positions().get(0).pointer()).equals(payload),"raw Intruder payload encoded once");
            if(t.positions().size()>1)yes(MiniJson.stringify(MiniJson.at(result,t.positions().get(1).pointer())).equals(MiniJson.stringify(MiniJson.at(MiniJson.parse(original),t.positions().get(1).pointer()))),"other field not double escaped");
        }
        PlainIntruderTemplate t=PlainIntruderTemplate.prepare("{\"a\":\"x\",\"b\":\"y\"}","*");reject(()->t.reassemble("{\"other\":\"x\",\"b\":\"y\"}"),"fixed fragment tamper");
        reject(()->t.reassemble(mutate(t,0,"one\",\"b\":\"two")),"ambiguous boundary blocked");
        reject(()->PlainIntruderTemplate.prepare("{\"a\":1}","/missing"),"unknown pointer rejected");
    }
    static void engineTests()throws Exception{
        String original="{\"GROUP_ID\":\"OS2701\",\"path\":\"C:\\\\a\\\\b\"}";
        for(Location l:List.of(Location.RAW_BODY,Location.JSON_FIELD,Location.FORM_FIELD,Location.QUERY_PARAM)){
            AesCodec c=codec();BridgeRule r=fieldRule(l,Location.RAW_BODY);BridgeConfig cfg=new BridgeConfig(c,List.of(r));BridgeEngine e=new BridgeEngine();e.apply(cfg);
            BridgeHttp.Request wire=encryptedRequest(l,original,c);
            var untouched=e.outgoing(wire,1,false);yes(!untouched.blocked()&&untouched.request()==wire,"raw ciphertext byte-identical pass "+l);
            String tricky="AAAAAAAAAAAAAAAAAAAAAA==";BridgeHttp.Request edited=e.edit(wire,cfg,r,tricky);
            yes(CryptoEnvelope.requestPlain(edited,r,c).equals(tricky),"cipher-shaped plaintext explicitly encrypted "+l);
            var sent=e.outgoing(edited,2,false);yes(!sent.blocked()&&sent.request().header(BridgeEngine.SEALED)==null,"sealed metadata stripped");
            var stage=e.prepareIntruder(wire,"/GROUP_ID");
            if(l==Location.QUERY_PARAM){
                yes(stage.request().text().equals(wire.text()),"query position does not move data to body");
                yes(CryptoEnvelope.pairValue(stage.request().query(),"data").equals(original),"query contains URL-encoded plaintext JSON");
                yes(stage.slotsInPath(),"query Intruder offsets in request line");
            }else if(l==Location.FORM_FIELD){
                yes(CryptoEnvelope.pairValue(stage.request().text(),"data").equals(original),"form still has encoded plaintext value");
                yes(!stage.slotsInPath(),"form Intruder offsets in body");
            }else yes(stage.request().text().equals(original),"clean Intruder JSON "+l);
            String payload="' OR 1=1\\n日本語";
            BridgeHttp.Request attack=stage.request();
            if(l==Location.QUERY_PARAM||l==Location.FORM_FIELD){
                String raw=l==Location.QUERY_PARAM?attack.path():attack.text();
                BridgeEngine.Slot slot=stage.slots().get(0);
                String encoded=java.net.URLEncoder.encode(payload,StandardCharsets.UTF_8).replace("+","%20");
                String updated=raw.substring(0,slot.startByte())+encoded+raw.substring(slot.endByte());
                attack=l==Location.QUERY_PARAM?attack.withPath(updated):attack.withText(updated);
            }else attack=attack.withText(mutate(stage.template(),0,payload));
            attack=attack.withHeader("Cookie","sid=new").withHeader("Authorization","Bearer new");
            if(l==Location.QUERY_PARAM)attack=attack.withPath(attack.path().replace("before=x%2fy","before=changed"));
            var out=e.outgoing(attack,3,false);yes(!out.blocked(),"Intruder sends "+l+" "+out.error());
            yes("sid=new".equals(out.request().header("Cookie")),"current Cookie retained "+l);yes("Bearer new".equals(out.request().header("Authorization")),"current authorization retained "+l);
            yes(out.request().header(BridgeEngine.STAGE)==null,"stage metadata not forwarded");
            String decoded=CryptoEnvelope.requestPlain(out.request(),r,c);yes(MiniJson.at(MiniJson.parse(decoded),"/GROUP_ID").equals(payload),"payload reached encrypted field "+l);yes(MiniJson.at(MiniJson.parse(decoded),"/path").equals("C:\\a\\b"),"unmodified escaped field preserved");
            if(l==Location.QUERY_PARAM){yes(out.request().query().contains("before=changed"),"other query retained");yes(out.request().bodySize()==0,"temporary GET-style body not forwarded");}
            if(l==Location.FORM_FIELD)yes(out.request().text().contains("before=x%2fy")&&out.request().text().endsWith("after=%2B"),"form encoding outside target preserved");
            yes(e.outgoing(stage.request().without(BridgeEngine.STAGE),4,false).blocked(),"removed stage header not sent as plaintext while active "+l);
            yes(e.outgoing(stage.request().withHeader("Host","other.example"),5,false).blocked(),"Host mismatch blocked");
            yes(e.outgoing(stage.request().withPath("/api/other"),6,false).blocked(),"staged path changes blocked");
            e.apply(null);yes(e.outgoing(edited,7,false).blocked(),"Repeater stopped sealed request blocked");yes(e.outgoing(stage.request(),8,false).blocked(),"Intruder stopped request blocked");
            reject(()->e.edit(wire,cfg,r,"new"),"old editor snapshot cannot edit after stop");e.close();
        }
        AesCodec c=codec();BridgeRule r=rule(Location.JSON_FIELD,Location.RAW_BODY);BridgeConfig cfg=new BridgeConfig(c,List.of(r));BridgeEngine e=new BridgeEngine();e.apply(cfg);
        BridgeHttp.Request req=encryptedRequest(Location.JSON_FIELD,original,c);
        yes(!e.outgoing(req,20,false).blocked(),"snapshot request starts");
        AesCodec wrong=new AesCodec("102132435465768798A9BACBDCEDFE0F",AesCodec.Format.HEX,IV,AesCodec.Format.HEX,AesCodec.Encoding.HEX_IV_DOT_CIPHER);e.apply(new BridgeConfig(wrong,List.of(r)));
        var reply=e.incoming(response(c.encrypt("検索結果😀")),20);yes(reply.error()==null&&reply.response().text().equals("検索結果😀"),"in-flight response uses old immutable profile");yes(reply.response().header("Content-Type").contains("charset=utf-8"),"normalized charset declared");yes(Integer.parseInt(reply.response().header("Content-Length"))==BridgeHttp.utf8("検索結果😀").length,"UTF8 byte Content-Length");
        e.apply(cfg);e.outgoing(req,21,true);byte[] gzip;
        try(ByteArrayOutputStream b=new ByteArrayOutputStream()){try(GZIPOutputStream g=new GZIPOutputStream(b)){g.write(BridgeHttp.utf8(c.encrypt("{\"ok\":true}")));}gzip=b.toByteArray();}
        BridgeHttp.Response wire=new BridgeHttp.Response(200,List.of(new BridgeHttp.Header("Content-Encoding","gzip"),new BridgeHttp.Header("ETag","wire-tag")),gzip);
        var proxy=e.incoming(wire,21);yes(proxy.response()==wire&&Arrays.equals(proxy.response().body(),gzip),"Proxy original compressed ciphertext restored without re-encryption");yes(proxy.plaintext().contains("{\"ok\":true}"),"proxy plaintext log still available");
        e.outgoing(req,22,false);var scanner=e.incoming(wire,22);yes(scanner.error()==null&&scanner.response().header("Content-Encoding")==null&&scanner.response().header("ETag")==null,"gzip Scanner representation normalized");yes(scanner.response().text().equals("{\"ok\":true}"),"Scanner receives plain JSON");
        e.outgoing(req,23,false);var failed=e.incoming(response("not valid ciphertext"),23);
        yes(failed.error()==null&&failed.response().text().equals("not valid ciphertext"),"expected plaintext Scanner error keeps real response without decode-failure spam");
        e.outgoing(req,230,false);var htmlError=new BridgeHttp.Response(403,List.of(new BridgeHttp.Header("Content-Type","text/html")),BridgeHttp.utf8("<html>forbidden</html>"));
        var html=e.incoming(htmlError,230);yes(html.error()==null&&html.response()==htmlError,"plain HTML 403 response is retained as-is");
        e.outgoing(req,231,false);var empty=e.incoming(new BridgeHttp.Response(204,List.of(),new byte[0]),231);
        yes(empty.error()==null&&empty.response().body().length==0,"empty response is not treated as ciphertext");
        e.outgoing(req,232,false);String corrupted=c.encrypt("valid");String tampered=corrupted.substring(0,corrupted.length()-1)+(corrupted.endsWith("0")?"1":"0");
        var malformed=e.incoming(response(tampered),232);yes(malformed.response().text().equals(tampered),"invalid but structurally-shaped cipher preserves original response");
        BridgeRule onlyResponse=rule(Location.NONE,Location.RAW_BODY);e.apply(new BridgeConfig(c,List.of(onlyResponse)));yes(!e.outgoing(request("/api/test","{}"),24,false).blocked(),"response-only rule doesn't look up request transform");yes(e.incoming(response(c.encrypt("ok")),24).response().text().equals("ok"),"response-only decode");
        BridgeRule overlap=new BridgeRule(true,"api.example.com","POST","^/api/",Location.JSON_FIELD,"/data",Location.RAW_BODY,"");e.apply(new BridgeConfig(c,List.of(r,overlap)));yes(e.matching(req)==r,"specific rule chosen over generic overlap");yes(!e.outgoing(req,25,false).blocked(),"matching no longer blocks specific requests");
        yes(new BridgeConfig(c,List.of(r,r)).matching(req)==r,"identical rules use first row");
        reject(()->CryptoEnvelope.pairValue("data=a&data=b","data"),"duplicate fields rejected");
        reject(()->BridgeHttp.decode(new byte[]{(byte)0xc3,0x28}),"invalid UTF8 doesn't silently replace");
        BridgeRule scoped=rule(Location.JSON_FIELD,Location.RAW_BODY);yes(!scoped.matches(new BridgeHttp.Request("api.example.com",80,false,"POST","/api/test",List.of(),new byte[0])),"scheme and port boundaries");
        e.apply(cfg);ExecutorService pool=Executors.newFixedThreadPool(8);List<Future<Boolean>> results=new ArrayList<>();
        for(int i=0;i<100;i++){int id=1000+i;results.add(pool.submit(()->!e.outgoing(req,id,false).blocked()&&e.incoming(response(c.encrypt("id="+id)),id).response().text().equals("id="+id)));}
        for(Future<Boolean> f:results)yes(f.get(),"parallel request/response correlation");pool.shutdown();e.close();
    }
    /** Regression: 0.4.0 rejected a plaintext Raw request instead of encrypting it. */
    static void autoConversionTests(){
        AesCodec c=codec();String inner="{\"GROUP_ID\":\"OS2701\"}";
        for(Location loc:List.of(Location.JSON_FIELD,Location.FORM_FIELD,Location.QUERY_PARAM,Location.RAW_BODY)){
            BridgeRule r=fieldRule(loc,Location.RAW_BODY);BridgeConfig cfg=new BridgeConfig(c,List.of(r));BridgeEngine e=new BridgeEngine();e.apply(cfg);
            BridgeHttp.Request encrypted=encryptedRequest(loc,inner,c);
            BridgeHttp.Request plain=switch(loc){
                case JSON_FIELD -> request("/api/test",MiniJson.stringify(Map.of("data",inner,"other","unchanged")));
                case FORM_FIELD -> request("/api/test","before=%2B&data="+java.net.URLEncoder.encode(inner,StandardCharsets.UTF_8)+"&after=1").withHeader("Content-Type","application/x-www-form-urlencoded");
                case QUERY_PARAM -> request("/api/test?before=1&data="+java.net.URLEncoder.encode(inner,StandardCharsets.UTF_8)+"&after=2","");
                case RAW_BODY -> request("/api/test",inner);
                default -> throw new AssertionError();
            };
            var pass=e.outgoing(encrypted,400+loc.ordinal(),false,true);
            yes(!pass.blocked()&&pass.request()==encrypted,"existing ciphertext unchanged: "+loc);
            var generated=e.outgoing(plain,500+loc.ordinal(),false,true);
            yes(!generated.blocked(),"plaintext auto-encrypted: "+loc+" / "+generated.error());
            yes(CryptoEnvelope.requestPlain(generated.request(),r,c).equals(inner),"decrypted auto-send equals plaintext: "+loc);
            yes(!CryptoEnvelope.selectedForOutgoing(loc==Location.QUERY_PARAM?generated.request().query():generated.request().text(),loc,r.requestField).equals(inner),"wire is not plaintext: "+loc);
            var prohibited=e.outgoing(plain,600+loc.ordinal(),false,false);
            yes(prohibited.blocked(),"Intruder without marker cannot auto-send plaintext: "+loc);
            var reply=e.incoming(response(c.encrypt("{\"ok\":true}")),500+loc.ordinal());
            yes(reply.error()==null&&reply.response().text().equals("{\"ok\":true}"),"reply auto-decrypted: "+loc);
            e.close();
        }
        AesCodec c2=codec();BridgeRule jr=fieldRule(Location.JSON_FIELD,Location.RAW_BODY);
        BridgeEngine e2=new BridgeEngine();e2.apply(new BridgeConfig(c2,List.of(jr)));
        BridgeHttp.Request nested=request("/api/test","{\"data\":{\"GROUP_ID\":\"OS2701\"}}");
        var nestedOut=e2.outgoing(nested,888,false,true);
        yes(!nestedOut.blocked(),"JSON object in protected field auto-encrypted");
        yes(CryptoEnvelope.requestPlain(nestedOut.request(),jr,c2).equals("{\"GROUP_ID\":\"OS2701\"}"),"nested JSON preserved");
        BridgeHttp.Request malformed=request("/api/test","{\"data\":\""+"AA".repeat(16)+"."+"00".repeat(32)+"\"}");
        yes(e2.outgoing(malformed,889,false,true).blocked(),"ciphertext-like invalid padding must block");
        e2.close();
    }
    static void parserTests(){
        reject(()->MiniJson.parse("{\"a\":1,\"a\":2}"),"duplicate JSON rejected");reject(()->MiniJson.parse("1١"),"non-ASCII digits rejected");
        reject(()->MiniJson.at(MiniJson.parse("[0,1]"),"/01"),"leading-zero pointer index rejected");reject(()->MiniJson.at(MiniJson.parse("{\"~2\":1}"),"/~2"),"invalid JSON Pointer escaping");
        yes(MiniJson.at(MiniJson.parse("{\"a/b~c\":1}"),"/a~1b~0c") instanceof MiniJson.NumberLiteral,"valid JSON Pointer");
        StringBuilder many=new StringBuilder("[");for(int i=0;i<257;i++){if(i>0)many.append(',');many.append(i);}many.append(']');reject(()->MiniJson.leaves(MiniJson.parse(many.toString())),"too many insertion points not silently ignored");
        reject(()->new BridgeRule(true,"api.example.com","POST","(a+)+",Location.RAW_BODY,"",Location.NONE,""),"path backtracking construct rejected");
    }
    static void additionalTests(){
        AesCodec c=codec();String longText="a".repeat(250_000);yes(c.decrypt(c.encrypt(longText)).equals(longText),"large HEX parsing has no recursive-regex stack growth");
        reject(()->c.decrypt(IV+"."+"A".repeat(300_000)+"!"),"large malformed hex rejected");
        reject(()->c.encrypt("a".repeat(1_000_001)),"oversized generated ciphertext rejected at source");
        reject(()->PlainIntruderTemplate.prepare("{\"a\":1}","/a,/missing"),"partly missing pointer filter rejected");
        String json="{\"n\":123,\"b\":false,\"z\":null,\"s\":\"\\n\"}";
        for(MiniJson.Leaf leaf:MiniJson.leaves(MiniJson.parse(json)))
            yes(MiniJson.stringify(MiniJson.parse(JsonPayload.mutate(json,leaf,leaf.value()))).equals(MiniJson.stringify(MiniJson.parse(json))),"Scanner baseline type unchanged "+leaf.pointer());
        MiniJson.Leaf n=MiniJson.leaves(MiniJson.parse(json)).get(0);
        yes(MiniJson.at(MiniJson.parse(JsonPayload.mutate(json,n,"456")),"/n") instanceof MiniJson.NumberLiteral,"numeric payload remains numeric");
        yes(MiniJson.at(MiniJson.parse(JsonPayload.mutate(json,n,"1 OR 1=1")),"/n").equals("1 OR 1=1"),"nonnumeric attack payload safely becomes string");
    }
}
