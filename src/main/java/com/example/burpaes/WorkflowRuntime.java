package com.example.burpaes;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/** Thread-safe live state for Token workflows. Values used for a request never live here. */
final class WorkflowRuntime {
    record Snapshot(long generation,List<WorkflowTokenRules.Token> tokens) {}
    record Status(boolean running,int configured,int enabled) {}
    record Activity(long calls,int macroResults) {
        String display(){return calls==0?"Session action: 未実行"
            :"Session action: "+calls+"回実行 / Macro結果 "+macroResults+"件";}
    }

    private final AtomicLong generation=new AtomicLong();
    private final ConcurrentHashMap<String,String> current=new ConcurrentHashMap<>();
    private volatile List<WorkflowTokenRules.Token> configured=List.of();
    private volatile boolean running;
    private volatile Consumer<Map<String,String>> listener=ignored->{};
    private final AtomicLong actionCalls=new AtomicLong();
    private volatile Activity activity=new Activity(0,0);
    private volatile Consumer<Activity> activityListener=ignored->{};
    private volatile String macroStatus="Macro途中処理: 未開始";
    private volatile Consumer<String> macroStatusListener=ignored->{};

    synchronized void configure(List<WorkflowTokenRules.Token> tokens,boolean enabled){
        List<WorkflowTokenRules.Token> copy=List.copyOf(tokens);
        boolean changed=!configured.equals(copy);
        configured=copy;running=enabled;
        generation.incrementAndGet();
        if(changed){current.clear();notifyListener();}
    }

    Snapshot snapshot(){
        return new Snapshot(generation.get(),running?configured:List.of());
    }

    Status status(){
        List<WorkflowTokenRules.Token> value=configured;
        return new Status(running,value.size(),(int)value.stream().filter(WorkflowTokenRules.Token::enabled).count());
    }

    synchronized void actionObserved(int macroResults){
        activity=new Activity(actionCalls.incrementAndGet(),Math.max(0,macroResults));
        activityListener.accept(activity);
    }

    Activity activity(){return activity;}

    void macroStatus(String value){
        macroStatus=value;macroStatusListener.accept(value);
    }

    void publish(Snapshot snapshot,String tokenId,TokenOps.Value value){
        if(snapshot.generation()!=generation.get())return;
        boolean present=snapshot.tokens().stream().anyMatch(t->t.enabled()&&t.id().equals(tokenId));
        if(!present)return;
        current.put(tokenId,TokenOps.display(value));
        notifyListener();
    }

    void reset(String tokenId){
        generation.incrementAndGet();
        current.remove(tokenId);
        notifyListener();
    }

    Map<String,String> current(){return Map.copyOf(current);}

    void setListener(Consumer<Map<String,String>> value){
        listener=value==null?ignored->{}:value;
        notifyListener();
    }

    void setActivityListener(Consumer<Activity> value){
        activityListener=value==null?ignored->{}:value;
        activityListener.accept(activity);
    }

    void setMacroStatusListener(Consumer<String> value){
        macroStatusListener=value==null?ignored->{}:value;
        macroStatusListener.accept(macroStatus);
    }

    private void notifyListener(){listener.accept(new LinkedHashMap<>(current));}
}
