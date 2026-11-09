package com.example.burpaes;
import java.util.*;
import java.util.regex.Pattern;
/** An explicit API boundary. The first matching row in BridgeConfig wins. */
public final class BridgeRule {
    public final boolean enabled;
    public final String host,method,pathExpression,scheme,port;
    public final PayloadTransform.Location requestLocation,responseLocation;
    public final String requestField,responseField,requestProfile,responseProfile;
    private final Pattern pattern;
    public BridgeRule(boolean e,String h,String m,String p,PayloadTransform.Location q,String qf,PayloadTransform.Location s,String sf){this(e,h,m,p,q,qf,s,sf,"default","default");}
    public BridgeRule(boolean e,String h,String m,String p,PayloadTransform.Location q,String qf,PayloadTransform.Location s,String sf,String qp,String sp){this(e,h,"*","*",m,p,q,qf,s,sf,qp,sp);}
    public BridgeRule(boolean e,String h,String scheme,String port,String m,String p,PayloadTransform.Location q,String qf,PayloadTransform.Location s,String sf,String qp,String sp){
        enabled=e;host=normalHost(clean(h));method=clean(m).toUpperCase(Locale.ROOT);pathExpression=clean(p);
        this.scheme=clean(scheme).toLowerCase(Locale.ROOT);this.port=clean(port);
        requestLocation=Objects.requireNonNull(q);responseLocation=Objects.requireNonNull(s);requestField=clean(qf);responseField=clean(sf);requestProfile=clean(qp);responseProfile=clean(sp);
        if(e){
            if(!host.matches("(?:\\*\\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?"))throw new IllegalArgumentException("ホストはポートを除いたホスト名またはIPv4を指定してください（全ホスト*は禁止）");
            if(!Set.of("*","https","http").contains(this.scheme))throw new IllegalArgumentException("方式はhttps / http / * です");
            if(!this.port.equals("*")){try{int n=Integer.parseInt(this.port);if(n<1||n>65535)throw new NumberFormatException();}catch(NumberFormatException ex){throw new IllegalArgumentException("ポートは1〜65535または*です");}}
            if(!method.matches("\\*|[A-Z][A-Z0-9_-]{0,31}"))throw new IllegalArgumentException("HTTPメソッドが不正です");
            if(!pathExpression.startsWith("^")||pathExpression.length()>512)throw new IllegalArgumentException("パス正規表現は^で始め、512文字以内にしてください");
            // Restore ordinary Java regex group/alternation/repeat functionality.
            // Refuse constructs with known unbounded backtracking hazards on request paths.
            SafePathRegex.validate(pathExpression);
            check(q,requestField,"要求");check(s,responseField,"応答");
            if(q==PayloadTransform.Location.NONE&&s==PayloadTransform.Location.NONE)throw new IllegalArgumentException("要求または応答を有効にしてください");
            if(q!=PayloadTransform.Location.NONE&&requestProfile.isBlank()||s!=PayloadTransform.Location.NONE&&responseProfile.isBlank())throw new IllegalArgumentException("暗号プロファイルを指定してください");
        }
        pattern=Pattern.compile(e?pathExpression:"(?!)");
    }
    private static String clean(String s){return s==null?"":s.trim();}
    private static void check(PayloadTransform.Location l,String f,String name){
        if(l==PayloadTransform.Location.JSON_FIELD&&!f.startsWith("/"))throw new IllegalArgumentException(name+"のJSON Pointerは /data の形式です");
        if((l==PayloadTransform.Location.FORM_FIELD||l==PayloadTransform.Location.QUERY_PARAM)&&f.isBlank())throw new IllegalArgumentException(name+"のパラメータ名を指定してください");
        if(name.equals("応答")&&l==PayloadTransform.Location.QUERY_PARAM)throw new IllegalArgumentException("応答にはQUERY_PARAMは使えません");
    }
    public boolean matches(BridgeHttp.Request r){
        String actual=normalHost(r.host());
        return enabled&&(host.startsWith("*.")?actual.endsWith(host.substring(1))&&actual.length()>host.length()-1:actual.equals(host))
            &&(scheme.equals("*")||scheme.equals(r.secure()?"https":"http"))&&(port.equals("*")||port.equals(Integer.toString(r.port())))
            &&(method.equals("*")||method.equalsIgnoreCase(r.method()))&&r.pathOnly().length()<=8192&&pattern.matcher(r.pathOnly()).find();
    }
    private static String normalHost(String value){
        String host=value.toLowerCase(Locale.ROOT);
        while(host.length()>1&&host.endsWith("."))host=host.substring(0,host.length()-1);
        return host;
    }
    /** Same matching target and same encrypt/decrypt placement: the compiled pattern follows these fields. */
    boolean sameShape(BridgeRule o){
        return o!=null&&enabled==o.enabled&&host.equals(o.host)&&scheme.equals(o.scheme)
            &&port.equals(o.port)&&method.equals(o.method)&&pathExpression.equals(o.pathExpression)
            &&requestLocation==o.requestLocation&&responseLocation==o.responseLocation
            &&requestField.equals(o.requestField)&&responseField.equals(o.responseField)
            &&requestProfile.equals(o.requestProfile)&&responseProfile.equals(o.responseProfile);
    }
}
