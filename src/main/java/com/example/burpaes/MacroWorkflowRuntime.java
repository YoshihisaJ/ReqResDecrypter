package com.example.burpaes;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Per-invocation state used while Burp executes one Macro between the Begin and Finish actions.
 * No value is shared between executions and no marker is added to an HTTP message.
 */
final class MacroWorkflowRuntime {
    record RequestResult(BridgeHttp.Request request,List<String> problems,boolean active,int updates) {}
    record ResponseResult(List<String> problems,boolean active,int takes) {}
    private record Flight(Execution execution,BridgeHttp.Request scopeRequest) {}

    private static final long TTL_MILLIS=120_000;

    private static final class Execution {
        final long id;
        final WorkflowRuntime.Snapshot snapshot;
        final BridgeConfig config;
        final long created;
        final Map<String,TokenOps.Value> values=new ConcurrentHashMap<>();
        final AtomicInteger takes=new AtomicInteger();
        final AtomicInteger updates=new AtomicInteger();
        volatile boolean finished;

        Execution(long id,WorkflowRuntime.Snapshot snapshot,BridgeConfig config,long created){
            this.id=id;this.snapshot=snapshot;this.config=config;this.created=created;
        }
    }

    private final WorkflowRuntime workflow;
    private final AtomicLong ids=new AtomicLong();
    private final ThreadLocal<Execution> current=new ThreadLocal<>();
    private final ConcurrentHashMap<Integer,Flight> flights=new ConcurrentHashMap<>();
    private final Map<Object,Execution> correlated=Collections.synchronizedMap(new IdentityHashMap<>());

    MacroWorkflowRuntime(WorkflowRuntime workflow){this.workflow=workflow;}

    boolean begin(BridgeConfig config){return begin(config,null);}

    boolean begin(BridgeConfig config,Object correlation){
        WorkflowRuntime.Snapshot snapshot=workflow.snapshot();
        if(config==null||snapshot.tokens().stream().noneMatch(WorkflowTokenRules.Token::enabled)){
            current.remove();workflow.macroStatus("Macro途中処理: Begin失敗（有効な設定なし）");return false;
        }
        expire();Execution execution=new Execution(ids.incrementAndGet(),snapshot,config,System.currentTimeMillis());
        current.set(execution);if(correlation!=null)correlated.put(correlation,execution);
        workflow.macroStatus("Macro途中処理: Begin実行済み");return true;
    }

    RequestResult beforeRequest(BridgeHttp.Request request,int messageId){return beforeRequest(request,messageId,null);}

    RequestResult beforeRequest(BridgeHttp.Request request,int messageId,Object correlation){
        Execution execution=validCurrent(correlation);
        if(execution==null)return new RequestResult(request,List.of(),false,0);
        List<String> problems=new ArrayList<>();BridgeHttp.Request updated=request;int updates=0;
        try{
            for(WorkflowTokenRules.Token token:execution.snapshot.tokens()){
                if(!token.enabled())continue;
                TokenOps.Value value=execution.values.get(token.id());
                if(value==null)continue;
                for(WorkflowTokenRules.Scope scope:token.update()){
                    if(!scope.matches(request))continue;
                    updated=TokenOps.update(updated,scope,value,token.encryptRule(),execution.config,null);updates++;
                }
            }
        }catch(RuntimeException failure){
            problems.add(BridgeEngine.safeError(failure));updated=request;updates=0;
        }
        if(takeMatches(execution,request))flights.put(messageId,new Flight(execution,request));
        if(updates>0){execution.updates.addAndGet(updates);workflow.macroStatus(
            "Macro途中処理: Update成功 "+execution.updates.get()+"件");}
        else workflow.macroStatus("Macro途中処理: Macro通信を確認");
        return new RequestResult(updated,List.copyOf(problems),true,updates);
    }

    ResponseResult afterResponse(int messageId,BridgeHttp.Request request,BridgeHttp.Response response){
        Flight flight=flights.remove(messageId);Execution execution=flight==null?null:flight.execution();
        if(execution==null||expired(execution))return new ResponseResult(List.of(),false,0);
        List<String> problems=new ArrayList<>();int takes=0;
        for(WorkflowTokenRules.Token token:execution.snapshot.tokens()){
            if(!token.enabled())continue;
            boolean matched=false,succeeded=false;TokenOps.Value newest=null;
            for(WorkflowTokenRules.Scope scope:token.take()){
                if(!scope.matches(flight.scopeRequest()))continue;
                matched=true;
                try{newest=TokenOps.take(request,response,scope,token.decryptRule(),execution.config);succeeded=true;takes++;}
                catch(RuntimeException failure){problems.add(token.name()+": "+BridgeEngine.safeError(failure));}
            }
            if(matched&&succeeded){
                execution.values.put(token.id(),newest);workflow.publish(execution.snapshot,token.id(),newest);
            }else if(matched)execution.values.remove(token.id());
        }
        if(takes>0){execution.takes.addAndGet(takes);workflow.macroStatus(
            "Macro途中処理: Take成功 "+execution.takes.get()+"件");}
        return new ResponseResult(List.copyOf(problems),true,takes);
    }

    void finish(){finish(null);}

    void finish(Object correlation){
        Execution execution=correlation==null?null:correlated.remove(correlation);
        if(execution==null)execution=current.get();
        if(current.get()==execution)current.remove();
        if(execution!=null){
            Execution finished=execution;finished.finished=true;
            flights.entrySet().removeIf(entry->entry.getValue().execution()==finished);
            synchronized(correlated){correlated.values().removeIf(value->value==finished);}
            workflow.macroStatus("Macro途中処理: 完了（Take "+finished.takes.get()
                +"件 / Update "+finished.updates.get()+"件）");
        }
        expire();
    }

    private boolean takeMatches(Execution execution,BridgeHttp.Request request){
        for(WorkflowTokenRules.Token token:execution.snapshot.tokens())if(token.enabled())
            for(WorkflowTokenRules.Scope scope:token.take())if(scope.matches(request))return true;
        return false;
    }

    private Execution validCurrent(Object correlation){
        Execution execution=current.get();
        if(execution!=null&&(execution.finished||expired(execution))){current.remove();execution=null;}
        if(execution==null&&correlation!=null)execution=correlated.get(correlation);
        if(execution!=null&&(execution.finished||expired(execution)))return null;
        return execution;
    }

    private static boolean expired(Execution execution){
        return execution.finished||System.currentTimeMillis()-execution.created>TTL_MILLIS;
    }

    private void expire(){
        flights.entrySet().removeIf(entry->expired(entry.getValue().execution()));
        synchronized(correlated){correlated.values().removeIf(MacroWorkflowRuntime::expired);}
    }
}
