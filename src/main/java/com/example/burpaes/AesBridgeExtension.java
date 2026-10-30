package com.example.burpaes;

import java.awt.BorderLayout;

import java.awt.Component;

import java.awt.Font;

import java.util.ArrayList;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import java.util.List;

import java.util.Locale;

import java.util.concurrent.atomic.AtomicBoolean;

import javax.swing.JMenuItem;

import javax.swing.JOptionPane;

import javax.swing.JPanel;

import javax.swing.JScrollPane;

import javax.swing.JTextArea;

import javax.swing.SwingUtilities;

import javax.swing.event.DocumentEvent;

import javax.swing.event.DocumentListener;

import com.example.burpaes.PayloadTransform.Location;

import burp.api.montoya.BurpExtension;

import burp.api.montoya.MontoyaApi;

import burp.api.montoya.core.ByteArray;

import burp.api.montoya.core.Range;

import burp.api.montoya.core.ToolType;

import burp.api.montoya.http.handler.HttpHandler;

import burp.api.montoya.http.handler.HttpRequestToBeSent;

import burp.api.montoya.http.handler.HttpResponseReceived;

import burp.api.montoya.http.handler.RequestToBeSentAction;

import burp.api.montoya.http.handler.ResponseReceivedAction;

import burp.api.montoya.http.message.HttpRequestResponse;

import burp.api.montoya.http.message.requests.HttpRequest;

import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.http.sessions.SessionHandlingAction;
import burp.api.montoya.http.sessions.SessionHandlingActionData;

import burp.api.montoya.intruder.HttpRequestTemplate;

import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;

import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointProvider;

import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPointType;

import burp.api.montoya.ui.Selection;

import burp.api.montoya.ui.contextmenu.ContextMenuEvent;

import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;

import burp.api.montoya.ui.editor.extension.EditorMode;

import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;

import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;

/** Thin Montoya adapter. All representation decisions live in the regression-tested BridgeEngine. */

public final class AesBridgeExtension implements BurpExtension,HttpHandler,SessionHandlingAction,AuditInsertionPointProvider,ContextMenuItemsProvider {

    private final BridgeEngine engine=new BridgeEngine();

    private final WorkflowRuntime workflowRuntime=new WorkflowRuntime();
    private final MacroWorkflowRuntime macroWorkflowRuntime=new MacroWorkflowRuntime(workflowRuntime);
    private final AtomicBoolean macroTimingWarning=new AtomicBoolean();
    private final AtomicBoolean firstActionTrace=new AtomicBoolean();

    private MontoyaApi api;

    private BridgeUi ui;

    private long lastErrorWindow;

    private int windowErrors;

    @Override public void initialize(MontoyaApi api){

        this.api=api;api.extension().setName("ReqResDecrypter");

        var store = api.persistence().extensionData();

        onEdt(() -> {

            ui = new BridgeUi(engine::apply,workflowRuntime);

            ui.setWorkflowHistorySource(()->{
                List<burp.api.montoya.proxy.ProxyHttpRequestResponse> history=api.proxy().history();
                List<WorkflowHistorySource.Item> choices=new ArrayList<>();
                int first=Math.max(0,history.size()-5000);
                for(int i=history.size()-1;i>=first;i--){
                    var exchange=history.get(i);
                    String time=exchange.time()==null?"":exchange.time()
                        .format(java.time.format.DateTimeFormatter.ofPattern("MM-dd HH:mm:ss"));
                    int status=exchange.response()==null?-1:exchange.response().statusCode();
                    int length=exchange.response()==null?-1:exchange.response().body().length();
                    var mime=exchange.mimeType();
                    String mimeName=mime==null||mime.name().equals("NONE")?"":mime.description();
                    var annotations=exchange.annotations();
                    String highlight=annotations!=null&&annotations.hasHighlightColor()
                        &&annotations.highlightColor()!=null?annotations.highlightColor().name():"";
                    String notes=annotations!=null&&annotations.hasNotes()?annotations.notes():"";
                    choices.add(new WorkflowHistorySource.Item(exchange.id(),time,
                        exchange.request().method(),exchange.request().httpService().host(),
                        exchange.request().path(),status,exchange.request().isInScope(),
                        length,mimeName,highlight,notes,
                        ()->new WorkflowHistorySource.Exchange(model(exchange.request()),
                            exchange.response()==null?null:model(exchange.response()))));
                }
                return choices;
            });

            ui.setProjectSaver(json -> store.setString("cryptobridge.settings.v1", json));
            ui.setWarningSink(message->api.logging().logToError(message));
            try {
                String saved = store.getString("cryptobridge.settings.v1");
                if (saved != null) ui.restoreProjectSettings(saved);
            } catch (RuntimeException ex) {
                engine.apply(null);
                workflowRuntime.configure(List.of(),false);
                api.logging().logToError("設定の復元失敗: " + BridgeEngine.safeError(ex));
            }

            api.userInterface().applyThemeToComponent(ui.component());

        });

        api.userInterface().registerSuiteTab("ReqResDecrypter",ui.component());

        api.http().registerHttpHandler(this);
        api.http().registerSessionHandlingAction(new MacroBeginAction());
        api.http().registerSessionHandlingAction(this);

        api.userInterface().registerContextMenuItemsProvider(this);

        api.userInterface().registerHttpRequestEditorProvider(context->new FullRequestEditor(context.editorMode()==EditorMode.READ_ONLY));

        api.userInterface().registerHttpRequestEditorProvider(context->new PlainRequestEditor(context.editorMode()!=EditorMode.READ_ONLY));

        api.userInterface().registerHttpResponseEditorProvider(context->new PlainResponseEditor());

        api.extension().registerUnloadingHandler(()->{workflowRuntime.configure(List.of(),false);engine.close();ui.close();});

        try{api.scanner().registerInsertionPointProvider(this);}catch(RuntimeException ex){api.logging().logToOutput("Scannerの独自挿入位置は、このエディションでは利用できません。");}


    }

    private static void onEdt(Runnable r){if(SwingUtilities.isEventDispatchThread())r.run();else try{SwingUtilities.invokeAndWait(r);}catch(Exception e){throw new IllegalStateException("UI更新に失敗しました",e);}}

    private synchronized void failure(String stage,String message){

        long now=System.currentTimeMillis();if(now-lastErrorWindow>30_000){lastErrorWindow=now;windowErrors=0;}

        if(++windowErrors<=10)api.logging().logToError(stage+" / "+message);

        else if(windowErrors==11)api.logging().logToError("短時間のエラー出力を抑制しました");


    }

    static BridgeHttp.Request model(HttpRequest r){

        return new BridgeHttp.Request(r.httpService().host(),r.httpService().port(),r.httpService().secure(),r.method(),r.path(),r.headers().stream().map(h->new BridgeHttp.Header(h.name(),h.value())).toList(),r.body().getBytes());

    }

    static BridgeHttp.Response model(HttpResponse r){return new BridgeHttp.Response(r.statusCode(),r.headers().stream().map(h->new BridgeHttp.Header(h.name(),h.value())).toList(),r.body().getBytes());}

    // Preserve unmodified headers, especially Host, :authority and Scanner fuzzing inputs.

    private static Map<String,List<String>> headerValues(List<BridgeHttp.Header> headers){
        Map<String,List<String>> values=new LinkedHashMap<>();
        for(BridgeHttp.Header h:headers){
            values.computeIfAbsent(h.name().toLowerCase(Locale.ROOT),n->new ArrayList<>()).add(h.value());
        }
        return values;
    }

    static HttpRequest apply(HttpRequest original,BridgeHttp.Request value){
        // Retain the exact HTTP service. Scanner may deliberately vary Host;
        // it must not be rewritten or normalized by this extension.
        var service=original.httpService();
        if(!service.host().equals(value.host())||service.port()!=value.port()
            ||service.secure()!=value.secure()||!original.method().equals(value.method()))
            throw new IllegalArgumentException("CB-TARGET: HTTP接続先またはメソッドが変わっています");

        Map<String,List<String>> desired=headerValues(value.headers());
        Map<String,List<String>> supplied=headerValues(original.headers().stream()
            .map(h->new BridgeHttp.Header(h.name(),h.value())).toList());
        Set<String> names=new LinkedHashSet<>(supplied.keySet());names.addAll(desired.keySet());
        for(String name:names){
            if((name.equals("host")||name.startsWith(":"))
                && !Objects.equals(supplied.get(name),desired.get(name)))
                throw new IllegalArgumentException("CB-TARGET: Host/HTTP2接続先ヘッダーは変更できません");
        }

        HttpRequest out=original;
        if(!original.path().equals(value.path()))out=out.withPath(value.path());
        if(!Arrays.equals(original.body().getBytes(),value.body()))
            out=out.withBody(ByteArray.byteArray(value.body()));

        // withBody updates Content-Length. Reconcile only headers that actually
        // changed, preserving every other header including duplicate Cookies.
        for(String name:names){
            if(name.equals("host")||name.startsWith(":"))continue;
            List<String> target=desired.getOrDefault(name,List.of());
            List<String> current=headerValues(out.headers().stream()
                .map(h->new BridgeHttp.Header(h.name(),h.value())).toList())
                .getOrDefault(name,List.of());
            if(current.equals(target))continue;
            for(int attempts=0;out.hasHeader(name);attempts++){
                if(attempts>=256)throw new IllegalArgumentException("CB-HDR: ヘッダーの削除に失敗しました");
                out=out.withRemovedHeader(name);
            }
            for(BridgeHttp.Header h:value.headers())
                if(h.name().equalsIgnoreCase(name))out=out.withAddedHeader(h.name(),h.value());
        }
        return out;
    }

    static HttpResponse apply(HttpResponse original,BridgeHttp.Response value){

        HttpResponse out=original.withStatusCode((short)value.status());

        for(var h:original.headers())if(!h.name().startsWith(":"))out=out.withRemovedHeader(h.name());

        for(var h:value.headers())if(!h.name().startsWith(":")&&!h.name().equalsIgnoreCase("Content-Length")&&!h.name().equalsIgnoreCase("Transfer-Encoding"))out=out.withAddedHeader(h.name(),h.value());

        return out.withBody(ByteArray.byteArray(value.body())).withRemovedHeader("Content-Length").withAddedHeader("Content-Length",Integer.toString(value.body().length));

    }

    private boolean relevant(HttpRequest r){

        for(var h:r.headers()){

            String n=h.name().toLowerCase(Locale.ROOT);

            if(n.startsWith("x-aesbridge-")||n.startsWith("x-cryptobridge-"))return true;

        }

        BridgeHttp.Request target=new BridgeHttp.Request(r.httpService().host(),r.httpService().port(),r.httpService().secure(),r.method(),r.path(),List.of(),new byte[0]);

        return engine.isProtected(target);

    }

    @Override public String name(){return "ReqResDecrypter Token Take / Update";}

    private final class MacroBeginAction implements SessionHandlingAction {
        @Override public String name(){return "ReqResDecrypter Macro Begin";}

        @Override public ActionResult performAction(SessionHandlingActionData data){
            if(!macroWorkflowRuntime.begin(engine.config(),data.annotations()))
                failure("Macro途中処理を開始できません","拡張が停止中か、有効なワークフローがありません");
            return ActionResult.actionResult(data.request(),data.annotations());
        }
    }

    /**
     * Burp calls this action once for the request being processed, after its Macro has completed.
     * Values are deliberately local to this invocation; Current is display-only and is never a
     * source for a later request.
     */
    @Override public ActionResult performAction(SessionHandlingActionData data){
        HttpRequest original=data.request();
        List<HttpRequestResponse> exchanges=data.macroRequestResponses()==null?List.of():data.macroRequestResponses();
        macroWorkflowRuntime.finish(data.annotations());
        workflowRuntime.actionObserved(exchanges.size());
        WorkflowRuntime.Snapshot snapshot=workflowRuntime.snapshot();
        WorkflowRuntime.Status workflowStatus=workflowRuntime.status();
        if(snapshot.tokens().isEmpty()){
            failure("Token取得を開始できません",workflowStatus.running()
                ?"有効なワークフローがありません（登録="+workflowStatus.configured()+"、有効="+workflowStatus.enabled()+"）"
                :"ReqResDecrypterが停止中です。暗号設定とAPIルールを適用してください");
            return ActionResult.actionResult(original,data.annotations());
        }
        BridgeConfig cfg=engine.config();
        if(cfg==null){
            failure("Token取得を開始できません","暗号設定が停止中です");
            return ActionResult.actionResult(original,data.annotations());
        }
        Map<String,TokenOps.Value> values=new LinkedHashMap<>();
        boolean intermediateUpdateObserved=false;
        try{
            if(firstActionTrace.compareAndSet(false,true))
                api.logging().logToOutput("Token actionを確認しました: Macro結果="+exchanges.size()
                    +"件、ワークフロー="+snapshot.tokens().size()+"件");
            if(exchanges.isEmpty()){
                failure("Token取得失敗","Macro結果が0件です。Session handling ruleでMacro実行の後に「"
                    +name()+"」を配置してください");
                return ActionResult.actionResult(original,data.annotations());
            }
            Map<String,Boolean> matchedScopes=new LinkedHashMap<>();
            for(WorkflowTokenRules.Token token:snapshot.tokens())matchedScopes.put(token.id(),false);
            for(HttpRequestResponse exchange:exchanges){
                if(exchange==null||exchange.request()==null)continue;
                BridgeHttp.Request request=model(exchange.request());
                // Any value available here was captured from an earlier Macro response. The public
                // API exposes this request only after it has already been sent.
                for(WorkflowTokenRules.Token token:snapshot.tokens())if(token.enabled()&&values.containsKey(token.id()))
                    for(WorkflowTokenRules.Scope scope:token.update())
                        if(scope.matches(request))intermediateUpdateObserved=true;

                BridgeHttp.Response response=exchange.response()==null?null:model(exchange.response());
                for(WorkflowTokenRules.Token token:snapshot.tokens()){
                    if(!token.enabled())continue;
                    boolean matched=false,succeeded=false;
                    TokenOps.Value newest=null;
                    for(WorkflowTokenRules.Scope scope:token.take()){
                        if(!scope.matches(request))continue;
                        matched=true;
                        matchedScopes.put(token.id(),true);
                        try{newest=TokenOps.take(request,response,scope,token.decryptRule(),cfg);succeeded=true;}
                        catch(RuntimeException takeFailure){
                            failure("Token取得失敗",token.name()+": "+BridgeEngine.safeError(takeFailure));
                        }
                    }
                    if(matched){
                        if(succeeded){values.put(token.id(),newest);workflowRuntime.publish(snapshot,token.id(),newest);}
                        else values.remove(token.id());
                    }
                }
            }

            for(WorkflowTokenRules.Token token:snapshot.tokens()){
                if(!token.enabled()||Boolean.TRUE.equals(matchedScopes.get(token.id())))continue;
                failure("Token取得失敗",token.name()+": Macro結果のProtocol / Host / Port / FileがTake Scopeに一致しません。"
                    +" Macro="+macroTargets(exchanges)+" / Take="+scopeTargets(token.take()));
            }

            if(intermediateUpdateObserved&&macroTimingWarning.compareAndSet(false,true)){
                api.logging().logToOutput("Macro途中のUpdate対象を検出しましたが、MontoyaのSessionHandlingActionには実行済み通信が渡されるため、途中Requestはここでは変更できません。最終リクエストへのTake / Updateは続行します。");
            }

            BridgeHttp.Request wire=model(original),baseline=null;
            if(wire.header(BridgeEngine.STAGE)!=null){
                try{baseline=engine.workflowStage(wire).original();}
                catch(RuntimeException unavailable){baseline=null;}
            }
            BridgeHttp.Request updated=wire;
            boolean updateMatched=false;
            for(WorkflowTokenRules.Token token:snapshot.tokens()){
                if(!token.enabled())continue;
                for(WorkflowTokenRules.Scope scope:token.update()){
                    if(!scope.matches(wire))continue;
                    updateMatched=true;
                    TokenOps.Value value=values.get(token.id());
                    if(value==null){
                        failure("Token更新をスキップ",token.name()+": このMacro実行では値を取得できませんでした");
                        return ActionResult.actionResult(original,data.annotations());
                    }
                    try{updated=TokenOps.update(updated,scope,value,token.encryptRule(),cfg,baseline);}
                    catch(RuntimeException updateFailure){
                        failure("Token更新失敗",token.name()+": "+BridgeEngine.safeError(updateFailure));
                        return ActionResult.actionResult(original,data.annotations());
                    }
                }
            }
            if(!updateMatched)
                failure("Token更新をスキップ","最終リクエストがUpdate Scopeに一致しません: "+wire.url());
            return ActionResult.actionResult(updated==wire?original:apply(original,updated),data.annotations());
        }catch(RuntimeException failure){
            this.failure("Session handling action",BridgeEngine.safeError(failure));
            return ActionResult.actionResult(original,data.annotations());
        }
    }

    private static String macroTargets(List<HttpRequestResponse> exchanges){
        LinkedHashSet<String> targets=new LinkedHashSet<>();
        for(HttpRequestResponse exchange:exchanges){
            if(exchange==null||exchange.request()==null)continue;
            HttpRequest request=exchange.request();
            targets.add((request.httpService().secure()?"https":"http")+"://"
                +request.httpService().host()+":"+request.httpService().port()+request.pathWithoutQuery());
        }
        return String.join(", ",targets);
    }

    private static String scopeTargets(List<WorkflowTokenRules.Scope> scopes){
        List<String> targets=new ArrayList<>();
        for(WorkflowTokenRules.Scope scope:scopes)
            targets.add(scope.protocol()+"://"+scope.host()+":"+scope.port()+scope.file());
        return String.join(", ",targets);
    }

    @Override public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request){

        try{

            BridgeHttp.Request before=model(request);
            MacroWorkflowRuntime.RequestResult macro=macroWorkflowRuntime.beforeRequest(before,request.messageId(),request.annotations());
            for(String problem:macro.problems())failure("Macro途中Token更新失敗",problem);

            if(!relevant(request))return RequestToBeSentAction.continueWith(
                macro.request()==before?request:apply(request,macro.request()));

            BridgeHttp.Request candidate=macro.request();

            // Intruder must supply a valid stage token; other Burp tools can send

            // manually edited plaintext which is encrypted before leaving Burp.

            ToolType toolType=request.toolSource().toolType();

            boolean implicitPlain=toolType==ToolType.REPEATER||toolType==ToolType.PROXY||toolType==ToolType.SCANNER;

            BridgeEngine.Outgoing result=engine.outgoing(candidate,request.messageId(),toolType==ToolType.PROXY,implicitPlain,toolType==ToolType.SCANNER);

            if(result.blocked()){failure("送信遮断",result.error());return RequestToBeSentAction.drop();}

            return RequestToBeSentAction.continueWith(result.request()==before?request:apply(request,result.request()));

        }catch(RuntimeException ex){failure("送信処理",BridgeEngine.safeError(ex));return RequestToBeSentAction.drop();}

    }

    // A response is modified only when the matching exchange is successfully decrypted.
    // Never fabricate HTTP 502: a real 4xx/5xx, redirect or plaintext error body
    // must remain the server's response, including its real status and headers.
    @Override public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response){
        try{
            MacroWorkflowRuntime.ResponseResult macro=macroWorkflowRuntime.afterResponse(response.messageId(),
                model(response.initiatingRequest()),model(response));
            for(String problem:macro.problems())failure("Macro途中Token取得失敗",problem);
            if(!engine.hasFlight(response.messageId()))
                return ResponseReceivedAction.continueWith(response);
            BridgeHttp.Response wire=model(response);
            BridgeEngine.Incoming result=engine.incoming(wire,response.messageId());
            if(result.error()!=null){
                failure("応答復号失敗",result.error());
                return ResponseReceivedAction.continueWith(response);
            }
            if(result.response()==wire)return ResponseReceivedAction.continueWith(response);
            return ResponseReceivedAction.continueWith(apply(response,result.response()));
        }catch(RuntimeException ex){
            failure("応答処理",BridgeEngine.safeError(ex));
            return ResponseReceivedAction.continueWith(response);
        }
    }

    @Override public List<Component> provideMenuItems(ContextMenuEvent event){

        HttpRequestResponse selected=event.selectedRequestResponses().isEmpty()?event.messageEditorRequestResponse().map(MessageEditorHttpRequestResponse::requestResponse).orElse(null):event.selectedRequestResponses().get(0);

        if(selected==null)return List.of();

        try{
            BridgeRule r=engine.matching(model(selected.request()));
            if(r==null||r.requestLocation==Location.NONE)return List.of();
        }catch(RuntimeException ex){return List.of();}

        JMenuItem item=new JMenuItem("Intruderへ送信");

        item.addActionListener(e->{try{

            BridgeEngine.Stage stage=engine.prepareIntruder(model(selected.request()),ui.intruderPointerFilter());HttpRequest staged=apply(selected.request(),stage.request());

            int offset;

            byte[] actual=staged.toByteArray().getBytes();

            if(stage.slotsInPath()){

                offset=PlainIntruderTemplate.findPathOffset(actual,staged.path());

            }else{

                offset=staged.bodyOffset();

                byte[] body=staged.body().getBytes();

                byte[] expected=stage.request().body();

                if(!Arrays.equals(body,expected))throw new IllegalArgumentException("CB-OFFSET: Intruder本文のUTF-8変換を確認できません");

            }

            List<Range> ranges=new ArrayList<>();

            for(var slot:stage.slots()){

                int a=offset+slot.startByte(),b=offset+slot.endByte();

                if(a<0||b>actual.length||a>=b)throw new IllegalArgumentException("CB-OFFSET: Intruderの挿入位置が不正です");

                ranges.add(Range.range(a,b));

            }

            api.intruder().sendToIntruder(staged.httpService(),HttpRequestTemplate.httpRequestTemplate(staged,ranges),"Crypto平文");


        }catch(RuntimeException ex){failure("Intruder準備",BridgeEngine.safeError(ex));JOptionPane.showMessageDialog(ui.component(),BridgeEngine.safeError(ex),"Intruderへ送信できません",JOptionPane.ERROR_MESSAGE);}});

        return List.of(item);

    }

    @Override public List<AuditInsertionPoint> provideInsertionPoints(HttpRequestResponse base){

        if(base==null)return List.of();

        try{

            BridgeConfig cfg=engine.config();BridgeHttp.Request req=model(base.request());BridgeRule r=cfg==null?null:cfg.matching(req);

            if(r==null||r.requestLocation==Location.NONE)return List.of();
            AesCodec codec=cfg.crypto(r,true);
            String raw=r.requestLocation==Location.QUERY_PARAM?req.query():req.text();
            boolean encrypted;
            try{encrypted=CryptoEnvelope.encryptedValueShape(raw,r.requestLocation,r.requestField,codec);}
            catch(RuntimeException malformed){return List.of();}
            if(!encrypted)return List.of();
            String json=engine.plaintext(req,r,cfg);

            if(!MiniJson.looksLikeContainer(json))return List.of(new Insertion(base.request(),req,cfg,r,json,null));

            return MiniJson.leaves(MiniJson.parse(json)).stream().map(leaf->(AuditInsertionPoint)new Insertion(base.request(),req,cfg,r,json,leaf)).toList();

        }catch(RuntimeException ex){failure("Scanner挿入位置の探索失敗",BridgeEngine.safeError(ex));return List.of();}

    }

    private final class Insertion implements AuditInsertionPoint {

        final HttpRequest source;final BridgeHttp.Request req;final BridgeConfig cfg;final BridgeRule rule;final String plain;final MiniJson.Leaf leaf;

        Insertion(HttpRequest source,BridgeHttp.Request req,BridgeConfig cfg,BridgeRule r,String plain,MiniJson.Leaf leaf){this.source=source;this.req=req;this.cfg=cfg;this.rule=r;this.plain=plain;this.leaf=leaf;}

        public String name(){return "Crypto復号値 "+(leaf==null?"全体":leaf.pointer());}

        public String baseValue(){return leaf==null?plain:leaf.value();}

        public AuditInsertionPointType type(){return AuditInsertionPointType.EXTENSION_PROVIDED;}

        public List<Range> issueHighlights(ByteArray payload){return List.of();}

        public HttpRequest buildHttpRequestWithPayload(ByteArray payload){

            try{String raw=BridgeHttp.decode(payload.getBytes());String mutated=leaf==null?raw:JsonPayload.mutate(plain,leaf,raw);

                return apply(source,engine.scannerEdit(req,cfg,rule,mutated));

            }catch(RuntimeException ex){failure("Scannerペイロードを遮断",BridgeEngine.safeError(ex));return apply(source,BridgeEngine.blockedPlaceholder(req));}

        }

    }

    private static JTextArea textArea(){JTextArea t=new JTextArea();t.setFont(new Font(Font.MONOSPACED,Font.PLAIN,13));t.setEditable(false);return t;}

    private abstract static class Editor {

        final JTextArea text=textArea();final JTextArea status=BridgeUi.note("");final JPanel panel=new JPanel(new BorderLayout());

        Editor(){panel.add(new JScrollPane(text));}

        public Component uiComponent(){return panel;}

        public Selection selectedData(){return null;}

    }

    private final class PlainRequestEditor extends Editor implements ExtensionProvidedHttpRequestEditor {

        final boolean editable;

        volatile PlainRequestState state=PlainRequestState.empty();

        volatile String currentText="";

        PlainRequestEditor(boolean editable){

            this.editable=editable;

            text.getDocument().addDocumentListener(new DocumentListener(){

                private void capture(){currentText=text.getText();}

                public void insertUpdate(DocumentEvent event){capture();}

                public void removeUpdate(DocumentEvent event){capture();}

                public void changedUpdate(DocumentEvent event){capture();}

            });

        }

        public String caption(){return editable?"平文編集":"復号";}

        public boolean isEnabledFor(HttpRequestResponse rr){try{if(!editable||rr==null||rr.request().hasHeader(BridgeEngine.STAGE))return false;BridgeRule r=engine.matching(model(rr.request()));return r!=null&&r.requestLocation!=Location.NONE;}catch(RuntimeException e){return false;}}

        public void setRequestResponse(HttpRequestResponse rr){onEdt(()->{

            state=PlainRequestState.invalid(rr);text.setEditable(false);text.setText("");

            if(rr==null)return;

            try{BridgeConfig snapshot=engine.config();BridgeHttp.Request base=model(rr.request());BridgeRule rule=snapshot==null?null:snapshot.matching(base);if(rule==null||rule.requestLocation==Location.NONE){status.setText("対象のリクエスト暗号化ルールがありません");return;}

                AesCodec codec=snapshot.crypto(rule,true);

                String selected=CryptoEnvelope.selectedForOutgoing(rule.requestLocation==Location.QUERY_PARAM?base.query():base.text(),rule.requestLocation,rule.requestField);

                // The editor may receive a plaintext Raw request after manual modification.

                // Do not force decryption on a value that is clearly not ciphertext.

                String original=codec.isCiphertextShaped(selected)?engine.plaintext(base,rule,snapshot):selected;

                text.setText(original);text.setCaretPosition(0);

                state=new PlainRequestState(rr,base,rule,snapshot,original,true);text.setEditable(editable);

                status.setText("対象: "+rule.requestField+" / "+rule.requestProfile);

            }catch(RuntimeException ex){status.setText("復号失敗（編集不可）: "+BridgeEngine.safeError(ex));}

        });}

        public boolean isModified(){

            PlainRequestState current=state;String edited=currentText;

            return editable&&current.valid()&&!current.original().equals(edited);

        }

        public HttpRequest getRequest(){

            PlainRequestState current=state;if(current.message()==null)return null;

            String edited=currentText;

            if(!editable||!current.valid()||current.original().equals(edited))return current.message().request();

            try{

                HttpRequest result=apply(current.message().request(),engine.edit(current.base(),current.snapshot(),current.rule(),edited));

                SwingUtilities.invokeLater(()->{if(state==current)status.setText("暗号化済み");});

                return result;

            }catch(RuntimeException ex){

                SwingUtilities.invokeLater(()->{if(state==current)status.setText("送信遮断: "+BridgeEngine.safeError(ex));});

                return apply(current.message().request(),BridgeEngine.blockedPlaceholder(current.base()));

            }

        }

    }

    private record PlainRequestState(HttpRequestResponse message,BridgeHttp.Request base,BridgeRule rule,

        BridgeConfig snapshot,String original,boolean valid){

        static PlainRequestState empty(){return invalid(null);}

        static PlainRequestState invalid(HttpRequestResponse message){return new PlainRequestState(message,null,null,null,"",false);}

    }

    /** Read-only complete HTTP request for History/Logger; wire Raw remains encrypted. */

    private final class FullRequestEditor extends Editor implements ExtensionProvidedHttpRequestEditor {

        final boolean enabled;HttpRequestResponse message;

        FullRequestEditor(boolean enabled){this.enabled=enabled;}

        public String caption(){return "復号リクエスト";}

        public boolean isEnabledFor(HttpRequestResponse rr){

            try{if(!enabled||rr==null||rr.request().hasHeader(BridgeEngine.STAGE))return false;

                BridgeRule r=engine.matching(model(rr.request()));return r!=null&&r.requestLocation!=Location.NONE;

            }catch(RuntimeException ex){return false;}

        }

        public void setRequestResponse(HttpRequestResponse rr){onEdt(()->{

            message=rr;text.setText("");status.setText("");if(rr==null)return;

            try{BridgeHttp.Request raw=model(rr.request());BridgeConfig cfg=engine.config();

                BridgeRule rule=cfg==null?null:cfg.matching(raw);

                if(rule==null){status.setText("適用済みのAPIルールがありません");return;}

                BridgeHttp.Request plain=CryptoEnvelope.decryptedRequest(raw,rule,cfg.crypto(rule,true));

                text.setText(plain.display());text.setCaretPosition(0);

                status.setText("読み取り専用");

            }catch(RuntimeException ex){status.setText("復号リクエストを表示できません: "+BridgeEngine.safeError(ex));}

        });}

        public boolean isModified(){return false;}

        public HttpRequest getRequest(){return message==null?null:message.request();}

    }

    private final class PlainResponseEditor extends Editor implements ExtensionProvidedHttpResponseEditor {

        HttpRequestResponse message;

        public String caption(){return "復号レスポンス";}

        public boolean isEnabledFor(HttpRequestResponse rr){

            try{if(rr==null||rr.response()==null)return false;

                BridgeRule r=engine.matching(model(rr.request()));return r!=null&&r.responseLocation!=Location.NONE;

            }catch(RuntimeException e){return false;}

        }

        public void setRequestResponse(HttpRequestResponse rr){onEdt(()->{

            message=rr;text.setText("");text.setEditable(false);status.setText("");

            if(rr==null||rr.response()==null)return;

            try{

                BridgeConfig cfg=engine.config();BridgeRule r=cfg==null?null:cfg.matching(model(rr.request()));

                if(r==null||r.responseLocation==Location.NONE)return;

                BridgeHttp.Response wire=model(rr.response());

                String outer=BridgeHttp.decode(BridgeHttp.uncompress(wire.body(),wire.header("Content-Encoding")));

                AesCodec codec=cfg.crypto(r,false);

                BridgeHttp.Response shown=CryptoEnvelope.encryptedValueShape(outer,r.responseLocation,r.responseField,codec)

                    ?CryptoEnvelope.decryptedResponse(wire,r,codec):wire;

                text.setText(shown.display());text.setCaretPosition(0);

                status.setText("読み取り専用");

            }catch(RuntimeException ex){status.setText("復号失敗: "+BridgeEngine.safeError(ex));}

        });}

        public boolean isModified(){return false;}

        public HttpResponse getResponse(){return message==null?null:message.response();}

    }

}
