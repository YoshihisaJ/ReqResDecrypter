package com.example.burpaes;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/** Thread-safe configuration and in-memory Token values. Current is never persisted. */
final class WorkflowRuntime {
    record Snapshot(long generation,List<WorkflowTokenRules.Token> tokens) {}

    private final AtomicLong generation=new AtomicLong();
    private final ConcurrentHashMap<String,String> current=new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String,TokenOps.Value> values=new ConcurrentHashMap<>();
    private volatile List<WorkflowTokenRules.Token> configured=List.of();
    private volatile boolean running;
    private volatile Consumer<Map<String,String>> listener=ignored->{};

    synchronized void configure(List<WorkflowTokenRules.Token> tokens,boolean enabled){
        List<WorkflowTokenRules.Token> copy=List.copyOf(tokens);
        configured=copy;running=enabled;
        generation.incrementAndGet();
        values.clear();current.clear();notifyListener();
    }

    Snapshot snapshot(){
        return new Snapshot(generation.get(),running?configured:List.of());
    }

    synchronized TokenOps.Value value(Snapshot snapshot,String tokenId){
        return snapshot.generation()==generation.get()?values.get(tokenId):null;
    }

    synchronized void publish(Snapshot snapshot,String tokenId,TokenOps.Value value){
        if(snapshot.generation()!=generation.get())return;
        boolean present=snapshot.tokens().stream().anyMatch(t->t.enabled()&&t.id().equals(tokenId));
        if(!present)return;
        values.put(tokenId,value);
        current.put(tokenId,TokenOps.display(value));
        notifyListener();
    }

    synchronized void clear(Snapshot snapshot,String tokenId){
        if(snapshot.generation()!=generation.get())return;
        values.remove(tokenId);
        current.remove(tokenId);notifyListener();
    }

    synchronized void reset(String tokenId){
        // Responses started before Reset cannot republish, while other values remain usable.
        generation.incrementAndGet();
        values.remove(tokenId);
        current.remove(tokenId);
        notifyListener();
    }

    Map<String,String> current(){return Map.copyOf(current);}

    void setListener(Consumer<Map<String,String>> value){
        listener=value==null?ignored->{}:value;
        notifyListener();
    }

    private void notifyListener(){listener.accept(new LinkedHashMap<>(current));}
}
