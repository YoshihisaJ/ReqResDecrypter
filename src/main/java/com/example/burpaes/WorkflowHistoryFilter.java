package com.example.burpaes;

import java.util.Locale;
import java.util.TreeSet;
import javax.swing.JComboBox;

/** Shared Proxy History-style row filters for the dedicated History windows. */
final class WorkflowHistoryFilter {
    static final String ALL="すべて";
    static final String[] STATUS={ALL,"2xx","3xx","4xx","5xx","応答なし"};
    private WorkflowHistoryFilter(){}

    static void choices(JComboBox<String> box,TreeSet<String> values){
        String selected=(String)box.getSelectedItem();
        box.removeAllItems();box.addItem(ALL);
        for(String value:values)if(!value.equals(ALL))box.addItem(value);
        box.setSelectedItem(selected!=null&&values.contains(selected)?selected:ALL);
    }

    static boolean matches(WorkflowHistorySource.Item item,String search,boolean onlyScope,
                           String host,String method,String status){
        return matches(item,search,onlyScope,false,host,method,status);
    }

    static boolean matches(WorkflowHistorySource.Item item,String search,boolean onlyScope,
                           boolean highlightedOnly,String host,String method,String status){
        if(onlyScope&&!item.inScope())return false;
        if(highlightedOnly&&!item.highlighted())return false;
        if(!ALL.equals(host)&&!item.host().equalsIgnoreCase(host))return false;
        if(!ALL.equals(method)&&!item.method().equalsIgnoreCase(method))return false;
        if(!ALL.equals(status)){
            if(status.equals("応答なし")){
                if(item.status()>=0)return false;
            }else{
                int code=item.status();
                if(code<0||code/100!=status.charAt(0)-'0')return false;
            }
        }
        String term=search.strip().toLowerCase(Locale.ROOT);
        return term.isEmpty()||(item.id()+" "+item.time()+" "+item.method()+" "+item.host()+" "
            +item.path()+" "+(item.status()<0?"":item.status())+" "+item.mimeType()+" "
            +item.notes()).toLowerCase(Locale.ROOT).contains(term);
    }
}
