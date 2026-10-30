package com.example.burpaes;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/** Automatically takes and updates configured values as matching HTTP traffic passes. */
final class WorkflowTrafficRuntime {
    record RequestResult(BridgeHttp.Request request,List<String> problems,int updates) {}
    record ResponseResult(List<String> problems,int takes) {}
    private record Stored(long generation,TokenOps.Value value) {}
    private record Pending(WorkflowRuntime.Snapshot snapshot,BridgeConfig config,BridgeHttp.Request scopeRequest) {}

    private final WorkflowRuntime workflow;
    private final ConcurrentHashMap<String,Stored> values=new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer,Pending> pending=new ConcurrentHashMap<>();

    WorkflowTrafficRuntime(WorkflowRuntime workflow){this.workflow=workflow;}

    RequestResult beforeRequest(BridgeHttp.Request request,int messageId,BridgeConfig config){
        WorkflowRuntime.Snapshot snapshot=workflow.snapshot();
        if(config==null||snapshot.tokens().isEmpty())return new RequestResult(request,List.of(),0);
        BridgeHttp.Request updated=request;List<String> problems=new ArrayList<>();int count=0;boolean takes=false;
        try{
            for(WorkflowTokenRules.Token token:snapshot.tokens()){
                if(!token.enabled())continue;
                if(token.take().stream().anyMatch(scope->scope.matches(request)))takes=true;
                Stored stored=values.get(token.id());
                if(stored==null||stored.generation()!=snapshot.generation())continue;
                for(WorkflowTokenRules.Scope scope:token.update()){
                    if(!scope.matches(request))continue;
                    updated=TokenOps.update(updated,scope,stored.value(),token.encryptRule(),config,null);count++;
                }
            }
        }catch(RuntimeException failure){
            problems.add(BridgeEngine.safeError(failure));updated=request;count=0;
        }
        if(takes)pending.put(messageId,new Pending(snapshot,config,request));
        return new RequestResult(updated,List.copyOf(problems),count);
    }

    ResponseResult afterResponse(int messageId,BridgeHttp.Request request,BridgeHttp.Response response){
        Pending item=pending.remove(messageId);
        if(item==null)return new ResponseResult(List.of(),0);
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
                values.put(token.id(),new Stored(item.snapshot().generation(),newest));
                workflow.publish(item.snapshot(),token.id(),newest);
            }else if(matched){
                values.remove(token.id());workflow.clear(item.snapshot(),token.id());
            }
        }
        return new ResponseResult(List.copyOf(problems),count);
    }
}
