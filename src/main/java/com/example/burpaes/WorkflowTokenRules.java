package com.example.burpaes;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Workflow rows authored in Token Editor: where a token is taken and where it is written back. */
final class WorkflowTokenRules {
    static final String AUTO="(auto)",NONE="(none)";
    static final Set<String> SOURCES=Set.of("REQUEST_URI_REGEX","REQUEST_HEADER_REGEX","REQUEST_BODY_REGEX",
        "RESPONSE_HEADER_REGEX","RESPONSE_BODY_REGEX");
    static final Set<String> TARGETS=Set.of("PATH_REGEX","HEADER_REGEX","BODY_REGEX");

    record Scope(String protocol,String host,String port,String file,String token,
                 String source,String target,String selector,int group,String historyId){
        Scope {
            host=normalHost(host);
            if(!Set.of("https","http","*").contains(protocol))
                throw new IllegalArgumentException("Protocol は http / https / * です");
            if(host.isBlank()||host.length()>255||!validHost(host))
                throw new IllegalArgumentException("Host or IP range が不正です");
            if(!port.equals("*")){
                try{int p=Integer.parseInt(port);if(p<1||p>65535)throw new NumberFormatException();}
                catch(NumberFormatException e){throw new IllegalArgumentException("Port は1～65535または*です");}
            }
            if(file.isEmpty()||!file.startsWith("/")||file.startsWith("//")||file.length()>2048
                ||file.indexOf('\r')>=0||file.indexOf('\n')>=0)
                throw new IllegalArgumentException("File は / で始まるAPIパスです");
            if(token.isBlank()||token.length()>512||group<1||group>20)
                throw new IllegalArgumentException("Token の正規表現・グループが不正です");
            Pattern compiled=Pattern.compile(token);
            if(compiled.matcher("").groupCount()<group)
                throw new IllegalArgumentException("Token の正規表現に取得グループがありません");
            if(!source.isEmpty()&&!SOURCES.contains(source))
                throw new IllegalArgumentException("Token の取得元が不正です");
            if(!target.isEmpty()&&!TARGETS.contains(target))
                throw new IllegalArgumentException("Token の反映先が不正です");
            if(source.isEmpty()&&target.isEmpty())
                throw new IllegalArgumentException("Get Regex で取得元・反映先を指定してください");
            if(selector.length()>4096)throw new IllegalArgumentException("Token のセレクターが長すぎます");
        }
        boolean matches(BridgeHttp.Request request){
            if(!protocol.equals("*")&&!protocol.equals(request.secure()?"https":"http"))return false;
            if(!port.equals("*")&&!port.equals(Integer.toString(request.port())))return false;
            if(!hostMatches(host,normalHost(request.host())))return false;
            return glob(file,request.pathOnly());
        }
    }
    record Token(String id,String name,String variable,boolean enabled,String decryptRule,String encryptRule,
                 List<Scope> take,List<Scope> update){
        Token {
            if(!id.matches("[a-zA-Z0-9_-]{1,64}")||!name.matches(".{1,80}")
                ||!variable.matches("[A-Za-z_][A-Za-z0-9_]{0,63}"))
                throw new IllegalArgumentException("Token Editor のID・名前・変数が不正です");
            if(!profileName(decryptRule)||!profileName(encryptRule))
                throw new IllegalArgumentException("暗号プロファイル名が不正です");
            take=List.copyOf(take);update=List.copyOf(update);
            if(take.isEmpty()||update.isEmpty()||take.size()>32||update.size()>32)
                throw new IllegalArgumentException("Take / Update Token をそれぞれ1～32件登録してください");
            for(Scope s:take)if(s.source().isEmpty())
                throw new IllegalArgumentException("Take Token Response は取得元を選択してください");
            for(Scope s:update)if(s.target().isEmpty())
                throw new IllegalArgumentException("Update Token Response は反映先を選択してください");
        }
        Token withEnabled(boolean value){return new Token(id,name,variable,value,decryptRule,encryptRule,take,update);}
    }
    private WorkflowTokenRules(){}

    static List<Token> parse(Object value){
        if(value==null)return List.of();
        if(!(value instanceof List<?> array)||array.size()>64)
            throw new IllegalArgumentException("ワークフローは最大64件です");
        List<Token> tokens=new ArrayList<>();Set<String> ids=new LinkedHashSet<>(),variables=new LinkedHashSet<>();
        for(Object item:array){
            Map<String,Object> m=map(item);
            List<Scope> take=scopes(m.get("take")),update=scopes(m.get("update"));
            Token t=new Token(str(m,"id"),str(m,"name"),str(m,"variable"),
                !Boolean.FALSE.equals(m.get("enabled")),str(m,"decryptRule",AUTO),
                str(m,"encryptRule",AUTO),take,update);
            if(!ids.add(t.id())||!variables.add(t.variable()))
                throw new IllegalArgumentException("ワークフローのIDまたは変数が重複しています");
            tokens.add(t);
        }
        return List.copyOf(tokens);
    }
    static Set<String> referencedProfiles(List<Token> tokens){
        Set<String> names=new LinkedHashSet<>();
        for(Token token:tokens){
            if(!token.decryptRule().equals(AUTO)&&!token.decryptRule().equals(NONE))
                names.add(token.decryptRule());
            if(!token.encryptRule().equals(AUTO)&&!token.encryptRule().equals(NONE))
                names.add(token.encryptRule());
        }
        return names;
    }

    /** Read both the v0.15 shape and the old workflow/profile shape used by v0.12.3. */
    static List<Token> parseWorkflow(String json){
        if(json==null||json.isBlank())return List.of();
        Map<String,Object> root=map(MiniJson.parse(json));
        if(root.containsKey("tokenRules"))return parse(root.get("tokenRules"));
        Object workflows=root.get("workflows");
        if(workflows==null)return List.of();
        if(!(workflows instanceof List<?> entries)||entries.size()>64)
            throw new IllegalArgumentException("保存されたワークフローが不正です");
        List<Token> result=new ArrayList<>();
        for(Object entry:entries){
            Map<String,Object> workflow=map(entry);
            if(workflow.containsKey("tokenRules"))result.addAll(parse(workflow.get("tokenRules")));
        }
        // Re-parse the flattened representation to check duplicate IDs and variables across old profiles.
        return parse(json(result));
    }

    static String workflowJson(List<Token> tokens){
        Map<String,Object> root=new LinkedHashMap<>();
        root.put("tokenRules",json(tokens));
        return MiniJson.stringify(root);
    }
    static List<Object> json(List<Token> tokens){
        List<Object> all=new ArrayList<>();
        for(Token token:tokens){
            Map<String,Object> row=new LinkedHashMap<>();
            row.put("id",token.id());row.put("name",token.name());row.put("variable",token.variable());
            row.put("enabled",token.enabled());row.put("decryptRule",token.decryptRule());
            row.put("encryptRule",token.encryptRule());
            row.put("take",scopeJson(token.take()));row.put("update",scopeJson(token.update()));all.add(row);
        }
        return all;
    }
    private static List<Scope> scopes(Object raw){
        if(!(raw instanceof List<?> entries)||entries.size()>32)
            throw new IllegalArgumentException("Token Scope は最大32件です");
        List<Scope> result=new ArrayList<>();
        for(Object item:entries){Map<String,Object> m=map(item);
            String group=str(m,"group","1");
            if(!group.matches("[0-9]{1,2}"))throw new IllegalArgumentException("Token group が不正です");
            result.add(new Scope(str(m,"protocol"),str(m,"host"),str(m,"port"),str(m,"file"),
                str(m,"token"),str(m,"source"),str(m,"target"),str(m,"selector"),
                Integer.parseInt(group),str(m,"historyId")));
        }
        return List.copyOf(result);
    }
    private static List<Object> scopeJson(List<Scope> scopes){
        List<Object> all=new ArrayList<>();
        for(Scope s:scopes){Map<String,Object> row=new LinkedHashMap<>();
            row.put("protocol",s.protocol());row.put("host",s.host());row.put("port",s.port());
            row.put("file",s.file());row.put("token",s.token());row.put("source",s.source());
            row.put("target",s.target());row.put("selector",s.selector());
            row.put("group",new MiniJson.NumberLiteral(Integer.toString(s.group())));
            if(!s.historyId().isEmpty())row.put("historyId",s.historyId());all.add(row);
        }
        return all;
    }
    static Scope picked(BridgeHttp.Request request,WorkflowSelection.Rule selected,String historyId){
        String file=request.pathOnly();
        if(selected.target().equals("PATH_REGEX")&&!selected.sample().isEmpty()){
            int first=file.indexOf(selected.sample());
            if(first>=0&&file.indexOf(selected.sample(),first+selected.sample().length())<0)
                file=file.substring(0,first)+"*"+file.substring(first+selected.sample().length());
        }
        return new Scope(request.secure()?"https":"http",request.host(),
            Integer.toString(request.port()),file,selected.regex(),selected.source(),
            selected.target(),selected.selector(),1,historyId);
    }
    static String newId(){return UUID.randomUUID().toString().replace("-","");}
    private static boolean profileName(String s){return s.equals(AUTO)||s.equals(NONE)
        ||s.matches("[A-Za-z0-9_-]{1,40}");}

    /** "test.com." and "test.com" are the same DNS name; Burp may report either form. */
    static String normalHost(String host){
        String h=host==null?"":host.strip().toLowerCase(Locale.ROOT);
        while(h.length()>1&&h.endsWith("."))h=h.substring(0,h.length()-1);
        return h;
    }
    private static boolean validHost(String host){
        if(host.equals("*"))return true;
        if(host.startsWith("*."))return host.substring(2).matches("[a-z0-9][a-z0-9.-]*");
        if(host.contains("/")){String[] cidr=host.split("/",-1);
            if(cidr.length!=2||!cidr[1].matches("[0-9]{1,2}"))return false;
            int bits=Integer.parseInt(cidr[1]);return bits<=32&&ipv4(cidr[0])>=0;
        }
        return host.matches("[a-z0-9][a-z0-9.-]*");
    }
    private static boolean hostMatches(String match,String actual){
        if(match.equals("*"))return true;
        if(match.startsWith("*."))return actual.endsWith(match.substring(1));
        if(match.contains("/")){
            String[] parts=match.split("/",2);long network=ipv4(parts[0]),address=ipv4(actual);
            if(network<0||address<0)return false;
            int bits=Integer.parseInt(parts[1]);long mask=bits==0?0:((0xffffffffL<<(32-bits))&0xffffffffL);
            return (network&mask)==(address&mask);
        }
        return match.equals(actual);
    }
    private static long ipv4(String ip){
        String[] octets=ip.split("\\.",-1);if(octets.length!=4)return -1;
        long result=0;for(String part:octets){
            if(!part.matches("[0-9]{1,3}"))return -1;
            int n=Integer.parseInt(part);if(n>255)return -1;
            result=(result<<8)|n;
        }
        return result;
    }
    private static boolean glob(String pattern,String text){
        StringBuilder regex=new StringBuilder("^");
        for(int i=0;i<pattern.length();i++){
            char c=pattern.charAt(i);
            if(c=='*'){
                if(i+1<pattern.length()&&pattern.charAt(i+1)=='*'){regex.append(".*");i++;}
                else regex.append("[^/]*");
            }else if(c=='?')regex.append('.');
            else regex.append(Pattern.quote(String.valueOf(c)));
        }
        regex.append('$');return Pattern.matches(regex.toString(),text);
    }
    private static Map<String,Object> map(Object item){
        if(!(item instanceof Map<?,?> m))throw new IllegalArgumentException("Token Scope が不正です");
        Map<String,Object> result=new LinkedHashMap<>();
        for(var e:m.entrySet())result.put(String.valueOf(e.getKey()),e.getValue());return result;
    }
    private static String str(Map<String,Object> m,String key){return str(m,key,"");}
    private static String str(Map<String,Object> m,String key,String defaultValue){
        Object value=m.get(key);
        if(value==null)return defaultValue;
        if(value instanceof MiniJson.NumberLiteral n)return n.value();
        if(!(value instanceof String s))throw new IllegalArgumentException("Token Scope "+key+" が不正です");
        return s;
    }
}
