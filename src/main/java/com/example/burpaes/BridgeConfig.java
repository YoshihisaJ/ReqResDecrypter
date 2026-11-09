package com.example.burpaes;
import java.util.*;

/** API rules are evaluated in table order. The first enabled match wins. */
public record BridgeConfig(Map<String,AesCodec> profiles,List<BridgeRule> rules){
    public BridgeConfig {
        profiles=Map.copyOf(profiles);
        rules=List.copyOf(rules);
        for(BridgeRule r:rules)if(r.enabled){
            if(r.requestLocation!=PayloadTransform.Location.NONE&&!profiles.containsKey(r.requestProfile)
                ||r.responseLocation!=PayloadTransform.Location.NONE&&!profiles.containsKey(r.responseProfile))
                throw new IllegalArgumentException("ルールが未定義の暗号プロファイルを参照しています");
        }
    }
    public BridgeConfig(AesCodec c,List<BridgeRule> r){this(Map.of("default",c),r);}

    public BridgeRule matching(BridgeHttp.Request req){
        for(BridgeRule r:rules){
            if(r.matches(req))return r;
        }
        return null;
    }

    public AesCodec crypto(BridgeRule r,boolean request){
        AesCodec c=profiles.get(request?r.requestProfile:r.responseProfile);
        if(c==null)throw new IllegalArgumentException("暗号プロファイルが見つかりません");
        return c;
    }

    /** True when another config has identical keys and rules, so an edit session may survive a re-apply. */
    public boolean sameCrypto(BridgeConfig other){
        if(other==null||rules.size()!=other.rules.size()||!profiles.keySet().equals(other.profiles.keySet()))return false;
        for(var e:profiles.entrySet())if(!e.getValue().sameCrypto(other.profiles.get(e.getKey())))return false;
        for(int i=0;i<rules.size();i++)if(!rules.get(i).sameShape(other.rules.get(i)))return false;
        return true;
    }
}
