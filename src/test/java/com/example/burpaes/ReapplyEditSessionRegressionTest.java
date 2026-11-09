package com.example.burpaes;
import java.util.List;
import static com.example.burpaes.PayloadTransform.Location.*;
/** A plaintext edit survives a no-op re-apply (same key and rules) but not a real change. */
public final class ReapplyEditSessionRegressionTest {
    static int checks;
    static void ok(boolean yes,String desc){checks++;if(!yes)throw new AssertionError(desc);}
    static boolean refusedConfig(Runnable action){
        try{action.run();return false;}
        catch(RuntimeException e){return e.getMessage()!=null&&e.getMessage().startsWith("CB-CONFIG");}
    }
    public static void main(String[] args){
        AesCodec codec=AdversarialRegressionTest.codec();
        BridgeRule r=AdversarialRegressionTest.fieldRule(JSON_FIELD,RAW_BODY);
        BridgeConfig cfgA=new BridgeConfig(codec,List.of(r));
        BridgeEngine engine=new BridgeEngine();engine.apply(cfgA);
        BridgeHttp.Request original=AdversarialRegressionTest.encryptedRequest(JSON_FIELD,"{\"GROUP_ID\":\"CH2612\"}",codec);
        // Baseline: editing under the live config seals, as before.
        BridgeHttp.Request sealed0=engine.edit(original,cfgA,r,"{\"GROUP_ID\":\"EDITED\"}");
        ok(sealed0.header(BridgeEngine.SEALED)!=null,"baseline edit under live config seals");

        // A value-equal re-apply: new objects, identical key and rules. Sessions are wiped,
        // and the edit tab still holds the OLD snapshot (cfgA, r).
        AesCodec codec2=AdversarialRegressionTest.codec();
        BridgeRule r2=AdversarialRegressionTest.fieldRule(JSON_FIELD,RAW_BODY);
        BridgeConfig cfgB=new BridgeConfig(codec2,List.of(r2));
        ok(cfgA!=cfgB&&cfgA.sameCrypto(cfgB),"re-applied config is a distinct but crypto-equal object");
        engine.apply(cfgB);
        // The stale snapshot must now be accepted and re-encrypted with the live config.
        BridgeHttp.Request sealed=engine.edit(original,cfgA,r,"{\"GROUP_ID\":\"AFTER-REAPPLY\"}");
        ok(sealed.header(BridgeEngine.SEALED)!=null,"stale snapshot edit still seals after a no-op re-apply");
        var out=engine.outgoing(sealed,700,false,true,false);
        ok(!out.blocked(),"sealed request from the stale snapshot sends");
        ok(out.request().header(BridgeEngine.SEALED)==null,"internal header stripped before the wire");
        ok(CryptoEnvelope.requestPlain(out.request(),r2,codec2).contains("AFTER-REAPPLY"),
            "edited plaintext is encrypted with the live crypto");

        // A genuine key change must refuse the stale snapshot (never encrypt under changed crypto).
        AesCodec otherKey=new AesCodec(AesCodec.Algorithm.AES_CBC_PKCS7,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",AesCodec.Format.HEX,
            AdversarialRegressionTest.IV,AesCodec.Format.HEX,AesCodec.Encoding.HEX_IV_DOT_CIPHER,"UTF-8");
        ok(!cfgA.sameCrypto(new BridgeConfig(otherKey,List.of(r))),"a changed key is not crypto-equal");
        engine.apply(new BridgeConfig(otherKey,List.of(AdversarialRegressionTest.fieldRule(JSON_FIELD,RAW_BODY))));
        ok(refusedConfig(()->engine.edit(original,cfgA,r,"{\"GROUP_ID\":\"X\"}")),
            "changed key refuses the stale edit snapshot");

        // Same key but a changed rule field must also refuse.
        BridgeRule changedField=new BridgeRule(true,"api.example.com","https","443","POST","^/api/test$",
            JSON_FIELD,"/other",RAW_BODY,"/data","default","default");
        ok(!cfgA.sameCrypto(new BridgeConfig(AdversarialRegressionTest.codec(),List.of(changedField))),
            "a changed rule field is not crypto-equal");
        engine.apply(new BridgeConfig(AdversarialRegressionTest.codec(),List.of(changedField)));
        ok(refusedConfig(()->engine.edit(original,cfgA,r,"{\"GROUP_ID\":\"Y\"}")),
            "changed rule field refuses the stale edit snapshot");

        // A stopped engine (config null) refuses too.
        engine.apply(null);
        ok(refusedConfig(()->engine.edit(original,cfgA,r,"{\"GROUP_ID\":\"Z\"}")),
            "stopped engine refuses the stale edit snapshot");
        System.out.println("PASS reapply edit session regression: "+checks+" checks");
    }
}
