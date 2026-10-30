package com.example.burpaes;
/** Preserve baseline numeric/boolean/null types, JSON-escape string attack payloads exactly once. */
public final class JsonPayload {
    private JsonPayload(){}
    public static String mutate(String json,MiniJson.Leaf leaf,String payload){
        Object root=MiniJson.parse(json),prior=MiniJson.at(root,leaf.pointer()),replacement=payload;
        if(!(prior instanceof String)){
            if(payload.equals(leaf.value()))return json;
            if(prior instanceof MiniJson.NumberLiteral&&payload.matches("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?"))replacement=new MiniJson.NumberLiteral(payload);
            else if(prior instanceof Boolean&&(payload.equals("true")||payload.equals("false")))replacement=Boolean.valueOf(payload);
            else if(prior==null&&payload.equals("null"))replacement=null;
        }
        return MiniJson.stringify(MiniJson.set(root,leaf.pointer(),replacement));
    }
}
