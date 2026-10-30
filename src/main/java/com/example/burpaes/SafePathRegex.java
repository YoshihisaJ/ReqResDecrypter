package com.example.burpaes;
/** Conservative regex safety validator: normal groups, alternatives and bounded repetitions allowed. */
final class SafePathRegex {
    private SafePathRegex(){}
    static void validate(String regex){
        if(regex.length()>512||!regex.startsWith("^"))throw new IllegalArgumentException("CB-REGEX: パス正規表現は^で始め512文字以内です");
        boolean classMode=false, escaped=false;
        int depth=0;
        boolean[] groupQuant=new boolean[65];
        boolean[] groupAlt=new boolean[65];
        boolean[] groupClosed=new boolean[65];
        for(int i=0;i<regex.length();i++){
            char c=regex.charAt(i);
            if(escaped){
                if(Character.isDigit(c)||c=='k'||c=='g')throw new IllegalArgumentException("CB-REGEX: 後方参照は禁止です");
                escaped=false;continue;
            }
            if(c=='\\'){groupClosed[depth]=false;escaped=true;continue;}
            if(c=='['){groupClosed[depth]=false;classMode=true;continue;}
            if(c==']'&&classMode){classMode=false;continue;}
            if(classMode)continue;
            if(c!='*'&&c!='+'&&c!='?'&&c!='{')groupClosed[depth]=false;
            if(c=='('){
                if(depth>=64)throw new IllegalArgumentException("CB-REGEX: ネストが深すぎます");
                if(i+1<regex.length()&&regex.charAt(i+1)=='?'){
                    if(i+2<regex.length()&&regex.charAt(i+2)==':')i+=2;
                    else throw new IllegalArgumentException("CB-REGEX: 先読み・後読み等の拡張グループには未対応です");
                }
                depth++;groupQuant[depth]=false;groupAlt[depth]=false;groupClosed[depth]=false;
            }else if(c=='|'){
                if(depth>0)groupAlt[depth]=true;
            }else if(c==')'){
                if(depth==0)throw new IllegalArgumentException("CB-REGEX: 括弧が一致しません");
                boolean hazardous=groupQuant[depth]||groupAlt[depth];
                depth--;groupClosed[depth]=hazardous;
            }else if(c=='*'||c=='+'||c=='?'||c=='{'){
                if(c=='{'&&!(i+1<regex.length()&&Character.isDigit(regex.charAt(i+1))))continue;
                if(c=='{'&&regex.indexOf('}',i)<0)throw new IllegalArgumentException("CB-REGEX: { }の指定が不正です");
                if(groupClosed[depth])throw new IllegalArgumentException("CB-REGEX: 繰返しを含むグループ全体の繰返しは安全のため禁止です");
                if(depth>0)groupQuant[depth]=true;
            }
        }
        if(depth!=0||classMode||escaped)throw new IllegalArgumentException("CB-REGEX: 括弧または文字クラスが閉じていません");
    }
}
