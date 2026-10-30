package com.example.burpaes;

import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/** Lazy access to Burp Proxy History; only selected exchanges become workflow samples. */
interface WorkflowHistorySource {
    record Exchange(BridgeHttp.Request request,BridgeHttp.Response response) {
        public Exchange {Objects.requireNonNull(request);}
    }
    record Item(int id,String time,String method,String host,String path,int status,
                boolean inScope,int responseLength,String mimeType,String highlightColor,
                String notes,Supplier<Exchange> opener){
        public Item {
            Objects.requireNonNull(opener);
            mimeType=mimeType==null?"":mimeType;
            highlightColor=highlightColor==null?"":highlightColor;
            notes=notes==null?"":notes;
        }
        Item(int id,String time,String method,String host,String path,int status,
             boolean inScope,Supplier<Exchange> opener){
            this(id,time,method,host,path,status,inScope,-1,"","","",opener);
        }
        Item(int id,String time,String method,String host,String path,int status,Supplier<Exchange> opener){
            this(id,time,method,host,path,status,true,opener);
        }
        boolean highlighted(){return !highlightColor.isBlank()&&!highlightColor.equals("NONE");}
        Exchange open(){return Objects.requireNonNull(opener.get(),"履歴の通信が取得できません");}
    }
    List<Item> recent();

    static WorkflowHistorySource empty(){return List::of;}
}
