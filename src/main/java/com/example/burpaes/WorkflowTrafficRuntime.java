package com.example.burpaes;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/** Automatically takes and updates configured values as matching HTTP traffic passes. */
final class WorkflowTrafficRuntime {
    record RequestResult(BridgeHttp.Request request,List<String> problems) {}
    record ResponseResult(List<String> problems,int takes) {}
    private record Pending(WorkflowRuntime.Snapshot snapshot,BridgeConfig config,
                           BridgeHttp.Request scopeRequest,long created) {}

    private static final int MAX_PENDING=4096;
    private static final long PENDING_TTL_NANOS=10*60_000_000_000L;

    private final WorkflowRuntime workflow;
    private final ConcurrentHashMap<Integer,Pending> pending=new ConcurrentHashMap<>();
    private final LongSupplier clock;

    WorkflowTrafficRuntime(WorkflowRuntime workflow){this(workflow,System::nanoTime);}
    WorkflowTrafficRuntime(WorkflowRuntime workflow,LongSupplier clock){
        this.workflow=workflow;this.clock=clock;
    }

    RequestResult beforeRequest(BridgeHttp.Request request,int messageId,BridgeConfig config){
        WorkflowRuntime.Snapshot snapshot=workflow.snapshot();
        if(config==null||snapshot.tokens().isEmpty())return new RequestResult(request,List.of());
        BridgeHttp.Request updated=request;List<String> problems=new ArrayList<>();Set<String> taking=new LinkedHashSet<>();
        try{
            for(WorkflowTokenRules.Token token:snapshot.tokens()){
                if(!token.enabled())continue;
                if(token.take().stream().anyMatch(scope->scope.matches(request)))taking.add(token.id());
                TokenOps.Value stored=workflow.value(snapshot,token.id());
                if(stored==null)continue;
                for(WorkflowTokenRules.Scope scope:token.update()){
                    if(!scope.matches(request))continue;
                    updated=TokenOps.update(updated,scope,stored,token.encryptRule(),config,null);
                }
            }
        }catch(RuntimeException failure){
            problems.add(BridgeEngine.safeError(failure));updated=request;
        }
        // Once a refresh starts, an older value must not be used while its response is pending.
        for(String tokenId:taking)workflow.clear(snapshot,tokenId);
        if(!taking.isEmpty()&&!remember(messageId,new Pending(snapshot,config,request,clock.getAsLong())))
            problems.add("応答待ちのToken通信が4096件に達したため、この通信からは取得しません");
        return new RequestResult(updated,List.copyOf(problems));
    }

    ResponseResult afterResponse(int messageId,BridgeHttp.Request request,BridgeHttp.Response response){
        Pending item=pending.remove(messageId);
        if(item==null||expired(item,clock.getAsLong()))return new ResponseResult(List.of(),0);
        List<String> problems=new ArrayList<>();int count=0;
        for(WorkflowTokenRules.Token token:item.snapshot().tokens()){
            if(!token.enabled())continue;
            boolean matched=false,succeeded=false;TokenOps.Value newest=null;
            for(WorkflowTokenRules.Scope scope:token.take()){
                if(!scope.matches(item.scopeRequest()))continue;
                matched=true;
                try{newest=TokenOps.take(request,response,scope,token.decryptRule(),item.config());succeeded=true;count++;}
                catch(RuntimeException failure){problems.add(token.name()+": "+BridgeEngine.safeError(failure));}
            }
            if(matched&&succeeded){
                workflow.publish(item.snapshot(),token.id(),newest);
            }else if(matched){
                workflow.clear(item.snapshot(),token.id());
            }
        }
        return new ResponseResult(List.copyOf(problems),count);
    }

    private synchronized boolean remember(int messageId,Pending item){
        long now=clock.getAsLong();
        pending.entrySet().removeIf(entry->expired(entry.getValue(),now));
        if(pending.size()>=MAX_PENDING&&!pending.containsKey(messageId))return false;
        pending.put(messageId,item);return true;
    }

    private static boolean expired(Pending item,long now){return now-item.created()>PENDING_TTL_NANOS;}
}
