package com.example.burpaes;

import java.awt.BorderLayout;

import java.awt.Component;

import java.awt.FlowLayout;

import java.awt.Font;

import java.awt.GridBagConstraints;

import java.awt.GridBagLayout;

import java.awt.GridLayout;

import java.awt.Insets;

import java.awt.Toolkit;

import java.awt.datatransfer.StringSelection;

import java.util.ArrayList;

import java.util.Arrays;

import java.util.LinkedHashMap;

import java.util.LinkedHashSet;

import java.util.List;

import java.util.Map;

import java.util.Set;

import java.util.concurrent.ArrayBlockingQueue;

import java.util.concurrent.ThreadPoolExecutor;

import java.util.concurrent.TimeUnit;

import java.util.concurrent.atomic.AtomicLong;

import java.util.function.Consumer;

import javax.swing.BorderFactory;

import javax.swing.DefaultCellEditor;

import javax.swing.JButton;

import javax.swing.JCheckBox;

import javax.swing.JComboBox;

import javax.swing.JComponent;

import javax.swing.JLabel;

import javax.swing.JOptionPane;

import javax.swing.JPanel;

import javax.swing.JPasswordField;

import javax.swing.JScrollPane;

import javax.swing.JSplitPane;

import javax.swing.JTabbedPane;

import javax.swing.JTable;

import javax.swing.JTextArea;

import javax.swing.JTextField;

import javax.swing.ListSelectionModel;

import javax.swing.SwingUtilities;

import javax.swing.UIManager;

import javax.swing.event.DocumentEvent;

import javax.swing.event.DocumentListener;

import javax.swing.table.DefaultTableModel;

import javax.swing.text.JTextComponent;

/** Draft configuration and active configuration are deliberately different states. All widgets live on the EDT. */

public final class BridgeUi implements AutoCloseable {

    private final JPanel main=new JPanel(new BorderLayout(8,8));

    final JTabbedPane pages=new JTabbedPane();

    private final Consumer<BridgeConfig> onApply;
    private final WorkflowRuntime workflowRuntime;
    private Consumer<String> projectSaver = ignored -> {};
    private Consumer<String> warningSink = ignored -> {};
    private String lastAppliedSettings;


    final JComboBox<String> profileNames=new JComboBox<>(),decoderProfile=new JComboBox<>();

    final JComboBox<AesCodec.Algorithm> algorithm=new JComboBox<>(AesCodec.Algorithm.values());

    final JComboBox<String> charset=new JComboBox<>(AesCodec.CHARSETS);

    final JPasswordField key=new JPasswordField(30),iv=new JPasswordField(30);

    final JComboBox<AesCodec.Format> keyFormat=new JComboBox<>(AesCodec.Format.values()),ivFormat=new JComboBox<>(AesCodec.Format.values());

    final JComboBox<AesCodec.Encoding> encoding=new JComboBox<>(AesCodec.Encoding.values());

    private final Map<String,ProfileDraft> drafts=new LinkedHashMap<>();

    private String selectedName="default";

    private boolean loading=false,syncing=false,lastEditedPlain=true,dirty=false,closed=false;

    private BridgeConfig active;

    final JTextArea plaintext=area(),ciphertext=area();
    final WorkflowPanel workflowPanel;

    final JTextArea decoderStatus=note("");



    private final JButton applyButton=new JButton("適用"),stopButton=new JButton("停止");

    private final JTextField intruderPointers=new JTextField("*",30);


    final DefaultTableModel rulesModel;

    final JTable rulesTable;

    private final JComboBox<String> requestLocation=new JComboBox<>(Arrays.stream(PayloadTransform.Location.values()).map(Enum::name).toArray(String[]::new)),responseLocation=new JComboBox<>(Arrays.stream(PayloadTransform.Location.values()).map(Enum::name).toArray(String[]::new));

    private final JComboBox<String> requestProfile=new JComboBox<>(),responseProfile=new JComboBox<>();

    private final JTextField requestSelector=new JTextField(24),responseSelector=new JTextField(24);

    private boolean detailLoading=false;

    private final AtomicLong revision=new AtomicLong();

    private final ThreadPoolExecutor worker=new ThreadPoolExecutor(1,1,10,TimeUnit.SECONDS,new ArrayBlockingQueue<>(1),r->{Thread t=new Thread(r,"CryptoBridge-Decoder");t.setDaemon(true);return t;},new ThreadPoolExecutor.DiscardOldestPolicy());

    private final javax.swing.Timer debounce;

    private static class ProfileDraft {

        AesCodec.Algorithm alg=AesCodec.Algorithm.AES_CBC_PKCS7;

        String cs="UTF-8",key="",iv="";

        AesCodec.Format keyFmt=AesCodec.Format.HEX,ivFmt=AesCodec.Format.HEX;

        AesCodec.Encoding enc=AesCodec.Encoding.HEX_IV_DOT_CIPHER;

        AesCodec build(){return new AesCodec(alg,key,keyFmt,alg==AesCodec.Algorithm.AES_GCM_NOPADDING?"":iv,ivFmt,enc,cs);}

        ProfileDraft copy(){ProfileDraft d=new ProfileDraft();d.alg=alg;d.cs=cs;d.key=key;d.iv=iv;d.keyFmt=keyFmt;d.ivFmt=ivFmt;d.enc=enc;return d;}

    }

    static JTextArea area(){JTextArea a=new JTextArea(12,30);a.setFont(new Font(Font.MONOSPACED,Font.PLAIN,13));a.setLineWrap(true);a.setWrapStyleWord(false);return a;}

    static JTextArea note(String s){JTextArea a=new JTextArea(s);a.setEditable(false);a.setOpaque(false);a.setLineWrap(true);a.setWrapStyleWord(true);a.setFont(UIManager.getFont("Label.font"));a.setRows(2);a.setBorder(BorderFactory.createEmptyBorder(3,3,3,3));return a;}

    public BridgeUi(Consumer<BridgeConfig> consumer){this(consumer,new WorkflowRuntime());}

    public BridgeUi(Consumer<BridgeConfig> consumer,WorkflowRuntime workflowRuntime){

        onApply=consumer;this.workflowRuntime=workflowRuntime;main.setBorder(BorderFactory.createEmptyBorder(8,8,8,8));

        debounce=new javax.swing.Timer(250,e->convertNow(false));debounce.setRepeats(false);

        drafts.put("default",new ProfileDraft());profileNames.addItem("default");decoderProfile.addItem("default");

        String[] columns={"有効","対象ホスト","プロトコル","ポート","HTTPメソッド","パス正規表現","リクエストの位置","リクエストセレクタ","リクエストプロファイル","レスポンスの位置","レスポンスセレクター","レスポンスプロファイル"};

        rulesModel=new DefaultTableModel(columns,0){@Override public Class<?> getColumnClass(int c){return c==0?Boolean.class:String.class;}};

        rulesTable=new JTable(rulesModel);rulesTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);rulesTable.setRowHeight(Math.max(26,rulesTable.getRowHeight()));

        rulesTable.putClientProperty("terminateEditOnFocusLost",Boolean.TRUE);

        int[] widths={50,170,70,65,85,220,135,155,160,135,155,160};

        for(int i=0;i<widths.length;i++)rulesTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);

        rulesTable.getColumnModel().getColumn(2).setCellEditor(new DefaultCellEditor(new JComboBox<>(new String[]{"https","http","*"})));

        for(int i=11;i>=6;i--)rulesTable.removeColumn(rulesTable.getColumnModel().getColumn(i));

        rulesModel.addRow(new Object[]{false,"api.example.com","https","443","POST","^/api/","JSON_FIELD","/data","default","JSON_FIELD","/data","default"});

        updateProfileEditors();

        JPanel top=new JPanel(new BorderLayout());

        JPanel actions=new JPanel(new FlowLayout(FlowLayout.RIGHT));actions.add(applyButton);actions.add(stopButton);top.add(actions,BorderLayout.EAST);main.add(top,BorderLayout.NORTH);

        workflowPanel=new WorkflowPanel(main,()->active,()->new ArrayList<>(drafts.keySet()),
            workflowRuntime,this::workflowChanged);
        pages.addTab("暗号設定",profilesTab());pages.addTab("APIルール",rulesTab());pages.addTab("ワークフロー",workflowTab());pages.addTab("Decoder",decoderTab());main.add(pages);

        load(drafts.get("default"));

        applyButton.addActionListener(e->{

            try{

                applyDraft();

            }catch(RuntimeException ex){errorDialog("設定エラー",ex);}

        });

        stopButton.addActionListener(e->{if(JOptionPane.showConfirmDialog(main,"停止しますか？","停止",JOptionPane.OK_CANCEL_OPTION)==JOptionPane.OK_OPTION)stop();});

        rulesModel.addTableModelListener(e->markDirty());
        listen(intruderPointers,()->{if(!loading)markDirty();});

        profileNames.addActionListener(e->{if(loading)return;String n=(String)profileNames.getSelectedItem();if(n==null||n.equals(selectedName))return;saveCurrent();selectedName=n;load(drafts.get(n));queueDecoder();});

        decoderProfile.addActionListener(e->queueDecoder());

        for(JTextComponent c:new JTextComponent[]{key,iv})listen(c,()->{if(!loading){saveCurrent();markDirty();updateProfileStatus();queueDecoder();}});

        for(JComboBox<?> c:new JComboBox<?>[]{algorithm,charset,keyFormat,ivFormat,encoding})c.addActionListener(e->{if(!loading){saveCurrent();markDirty();updateProfileStatus();queueDecoder();}});

        listen(plaintext,()->{if(!syncing){lastEditedPlain=true;queueDecoder();}});listen(ciphertext,()->{if(!syncing){lastEditedPlain=false;queueDecoder();}});

        rulesTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        rulesTable.getSelectionModel().addListSelectionListener(e->{if(!e.getValueIsAdjusting())loadRuleDetails();});

        requestLocation.addActionListener(e->{setRuleDetail(6,requestLocation.getSelectedItem());updateDetailEnabled();});

        responseLocation.addActionListener(e->{setRuleDetail(9,responseLocation.getSelectedItem());updateDetailEnabled();});

        requestProfile.addActionListener(e->setRuleDetail(8,requestProfile.getSelectedItem()));responseProfile.addActionListener(e->setRuleDetail(11,responseProfile.getSelectedItem()));

        listen(requestSelector,()->setRuleDetail(7,requestSelector.getText()));listen(responseSelector,()->setRuleDetail(10,responseSelector.getText()));

        rulesTable.setRowSelectionInterval(0,0);

        updateState();updateProfileStatus();

        UiFonts.apply(main);

    }

    public Component component(){return main;}

    public void setWorkflowHistorySource(WorkflowHistorySource source){
        workflowPanel.setHistorySource(source);
    }

    public String intruderPointerFilter(){return intruderPointers.getText().trim();}


    public boolean isDirty(){return dirty;}

    public BridgeConfig activeConfig(){return active;}


    private static void edt(Runnable r){if(SwingUtilities.isEventDispatchThread())r.run();else SwingUtilities.invokeLater(r);}

    private void errorDialog(String title,RuntimeException ex){JOptionPane.showMessageDialog(main,BridgeEngine.safeError(ex),title,JOptionPane.ERROR_MESSAGE);}

    private void saveCurrent(){if(loading)return;ProfileDraft d=drafts.get(selectedName);if(d==null)return;

        d.alg=(AesCodec.Algorithm)algorithm.getSelectedItem();d.cs=(String)charset.getSelectedItem();char[] k=key.getPassword(),v=iv.getPassword();

        d.key=new String(k);d.iv=new String(v);Arrays.fill(k,'\0');Arrays.fill(v,'\0');d.keyFmt=(AesCodec.Format)keyFormat.getSelectedItem();d.ivFmt=(AesCodec.Format)ivFormat.getSelectedItem();d.enc=(AesCodec.Encoding)encoding.getSelectedItem();

    }

    private void load(ProfileDraft d){loading=true;try{algorithm.setSelectedItem(d.alg);charset.setSelectedItem(d.cs);key.setText(d.key);iv.setText(d.iv);keyFormat.setSelectedItem(d.keyFmt);ivFormat.setSelectedItem(d.ivFmt);encoding.setSelectedItem(d.enc);}finally{loading=false;}updateProfileStatus();}

    private void markDirty(){if(!loading){dirty=true;updateState();}}

    private void updateState(){stopButton.setEnabled(active!=null);}

    private void updateProfileEditors(){

        detailLoading=true;try{Object a=requestProfile.getSelectedItem(),b=responseProfile.getSelectedItem();requestProfile.removeAllItems();responseProfile.removeAllItems();for(String n:drafts.keySet()){requestProfile.addItem(n);responseProfile.addItem(n);}requestProfile.setSelectedItem(a);responseProfile.setSelectedItem(b);}finally{detailLoading=false;}loadRuleDetails();

    }

    private void setRuleDetail(int column,Object value){if(detailLoading)return;int row=rulesTable.getSelectedRow();if(row>=0)rulesModel.setValueAt(value,row,column);}

    private void loadRuleDetails(){int row=rulesTable.getSelectedRow();detailLoading=true;try{

        if(row<0){requestSelector.setText("");responseSelector.setText("");return;}

        requestLocation.setSelectedItem(rulesModel.getValueAt(row,6));requestSelector.setText(String.valueOf(rulesModel.getValueAt(row,7)));requestProfile.setSelectedItem(rulesModel.getValueAt(row,8));

        responseLocation.setSelectedItem(rulesModel.getValueAt(row,9));responseSelector.setText(String.valueOf(rulesModel.getValueAt(row,10)));responseProfile.setSelectedItem(rulesModel.getValueAt(row,11));

    }finally{detailLoading=false;updateDetailEnabled();}}

    private void updateDetailEnabled(){boolean selected=rulesTable.getSelectedRow()>=0;requestLocation.setEnabled(selected);responseLocation.setEnabled(selected);

        String q=String.valueOf(requestLocation.getSelectedItem()),r=String.valueOf(responseLocation.getSelectedItem());

        requestSelector.setEnabled(selected&&!q.equals("NONE")&&!q.equals("RAW_BODY"));responseSelector.setEnabled(selected&&!r.equals("NONE")&&!r.equals("RAW_BODY"));requestProfile.setEnabled(selected&&!q.equals("NONE"));responseProfile.setEnabled(selected&&!r.equals("NONE"));

    }

    private JComponent ruleSide(String title,JComboBox<String> location,JTextField selector,JComboBox<String> profile){

        JPanel p=new JPanel(new GridBagLayout());p.setBorder(BorderFactory.createTitledBorder(title));GridBagConstraints g=new GridBagConstraints();g.insets=new Insets(7,8,7,8);g.fill=GridBagConstraints.HORIZONTAL;

        Object[][] fields={{"対象位置",location},{"セレクター",selector},{"暗号プロファイル",profile}};

        for(int i=0;i<fields.length;i++){g.gridy=i;g.gridx=0;g.weightx=0;p.add(new JLabel((String)fields[i][0]),g);g.gridx=1;g.weightx=1;p.add((Component)fields[i][1],g);}return p;

    }

    private void updateProfileStatus(){
        AesCodec.Algorithm a=(AesCodec.Algorithm)algorithm.getSelectedItem();
        if(a==null)return;
        boolean ivNeeded=a.ivSize!=0&&a!=AesCodec.Algorithm.AES_GCM_NOPADDING;
        iv.setEnabled(ivNeeded);ivFormat.setEnabled(ivNeeded);
    }

    public BridgeConfig validateDraft(){

        if(rulesTable.isEditing()&&!rulesTable.getCellEditor().stopCellEditing())throw new IllegalArgumentException("編集しているセルを確定してください");

        saveCurrent();List<BridgeRule> rules=new ArrayList<>();Set<String> used=new LinkedHashSet<>();

        for(int row=0;row<rulesModel.getRowCount();row++){

            if(!Boolean.TRUE.equals(rulesModel.getValueAt(row,0)))continue; // Disabled drafts do not block unrelated working rules.

            String[] v=new String[11];for(int c=0;c<11;c++){Object x=rulesModel.getValueAt(row,c+1);v[c]=x==null?"":x.toString();}

            try{BridgeRule r=new BridgeRule(true,v[0],v[1],v[2],v[3],v[4],PayloadTransform.Location.valueOf(v[5]),v[6],PayloadTransform.Location.valueOf(v[8]),v[9],v[7],v[10]);

                rules.add(r);if(r.requestLocation!=PayloadTransform.Location.NONE)used.add(r.requestProfile);if(r.responseLocation!=PayloadTransform.Location.NONE)used.add(r.responseProfile);

            }catch(RuntimeException ex){throw new IllegalArgumentException("APIルール "+(row+1)+"行目: "+BridgeEngine.safeError(ex));}

        }

        if(rules.isEmpty())throw new IllegalArgumentException("有効なAPIルールを1件以上設定してください");

        used.addAll(WorkflowTokenRules.referencedProfiles(workflowPanel.tokens()));
        Map<String,AesCodec> codecs=new LinkedHashMap<>();for(String n:used){ProfileDraft d=drafts.get(n);if(d==null)throw new IllegalArgumentException("プロファイル「"+n+"」がありません");try{codecs.put(n,d.build());}catch(RuntimeException e){throw new IllegalArgumentException("プロファイル「"+n+"」: "+BridgeEngine.safeError(e));}}

        return new BridgeConfig(codecs,rules);

    }

    public void setProjectSaver(Consumer<String> saver){projectSaver=java.util.Objects.requireNonNull(saver);}
    public void setWarningSink(Consumer<String> sink){warningSink=java.util.Objects.requireNonNull(sink);}

    private void workflowChanged(List<WorkflowTokenRules.Token> tokens){
        if(loading)return;
        // Validate every profile reference before the editor commits the mutation.
        for(String name:WorkflowTokenRules.referencedProfiles(tokens)){
            ProfileDraft draft=drafts.get(name);
            if(draft==null)throw new IllegalArgumentException("暗号プロファイルがありません: "+name);
            draft.build();
        }
        dirty=true;
        if(active!=null){
            BridgeConfig cfg=validateDraftFor(tokens);
            String json=serializeSettings(true,tokens);
            // Reapplying invalidates open Repeater, Intruder and Scanner sessions.
            if(!keepsActiveConfig(json,tokens)){onApply.accept(cfg);active=cfg;}
            workflowRuntime.configure(tokens,true);
            lastAppliedSettings=json;
        }else{
            workflowRuntime.configure(tokens,false);
            lastAppliedSettings=serializeSettings(false,tokens);
        }
        dirty=false;updateState();projectSaver.accept(lastAppliedSettings);
    }

    private boolean keepsActiveConfig(String json,List<WorkflowTokenRules.Token> tokens){
        return lastAppliedSettings!=null
            &&active.profiles().keySet().containsAll(WorkflowTokenRules.referencedProfiles(tokens))
            &&withoutWorkflow(json).equals(withoutWorkflow(lastAppliedSettings));
    }

    private static String withoutWorkflow(String json){
        Map<String,Object> state=jsonObject(MiniJson.parse(json));
        state.remove("workflow");
        return MiniJson.stringify(state);
    }

    private BridgeConfig validateDraftFor(List<WorkflowTokenRules.Token> tokens){
        // validateDraft normally reads the panel. Build the same config while the candidate is still pending.
        saveCurrent();List<BridgeRule> rules=new ArrayList<>();Set<String> used=new LinkedHashSet<>();
        for(int row=0;row<rulesModel.getRowCount();row++){
            if(!Boolean.TRUE.equals(rulesModel.getValueAt(row,0)))continue;
            String[] v=new String[11];for(int c=0;c<11;c++){Object x=rulesModel.getValueAt(row,c+1);v[c]=x==null?"":x.toString();}
            BridgeRule rule=new BridgeRule(true,v[0],v[1],v[2],v[3],v[4],PayloadTransform.Location.valueOf(v[5]),v[6],PayloadTransform.Location.valueOf(v[8]),v[9],v[7],v[10]);
            rules.add(rule);if(rule.requestLocation!=PayloadTransform.Location.NONE)used.add(rule.requestProfile);
            if(rule.responseLocation!=PayloadTransform.Location.NONE)used.add(rule.responseProfile);
        }
        if(rules.isEmpty())throw new IllegalArgumentException("有効なAPIルールを1件以上設定してください");
        used.addAll(WorkflowTokenRules.referencedProfiles(tokens));
        Map<String,AesCodec> codecs=new LinkedHashMap<>();
        for(String name:used){ProfileDraft draft=drafts.get(name);if(draft==null)throw new IllegalArgumentException("プロファイル「"+name+"」がありません");codecs.put(name,draft.build());}
        return new BridgeConfig(codecs,rules);
    }

    public void applyDraft(){
        BridgeConfig cfg=validateDraft();
        List<WorkflowTokenRules.Token> tokens=workflowPanel.tokens();
        String json=serializeSettings(true,tokens);
        onApply.accept(cfg);
        workflowRuntime.configure(tokens,true);
        active=cfg;lastAppliedSettings=json;dirty=false;updateState();
        projectSaver.accept(json);
    }

    public void stop(){
        if(lastAppliedSettings==null){onApply.accept(null);workflowRuntime.configure(workflowPanel.tokens(),false);active=null;updateState();return;}
        Map<String,Object> state=jsonObject(MiniJson.parse(lastAppliedSettings));
        state.put("enabled",false);
        String json=MiniJson.stringify(state);
        onApply.accept(null);workflowRuntime.configure(workflowPanel.tokens(),false);active=null;lastAppliedSettings=json;updateState();
        projectSaver.accept(json);
    }

    private String serializeSettings(boolean enabled,List<WorkflowTokenRules.Token> tokens){
        saveCurrent();
        Map<String,Object> state=new LinkedHashMap<>();
        state.put("version",new MiniJson.NumberLiteral("1"));
        state.put("enabled",enabled);
        Map<String,Object> profiles=new LinkedHashMap<>();
        for(var e:drafts.entrySet()){
            ProfileDraft d=e.getValue();Map<String,Object> profile=new LinkedHashMap<>();
            profile.put("algorithm",d.alg.name());profile.put("charset",d.cs);
            profile.put("key",d.key);profile.put("iv",d.iv);
            profile.put("keyFormat",d.keyFmt.name());profile.put("ivFormat",d.ivFmt.name());
            profile.put("encoding",d.enc.name());profiles.put(e.getKey(),profile);
        }
        state.put("profiles",profiles);
        List<Object> rules=new ArrayList<>();
        for(int row=0;row<rulesModel.getRowCount();row++){
            List<Object> columns=new ArrayList<>();
            for(int col=0;col<rulesModel.getColumnCount();col++){
                Object v=rulesModel.getValueAt(row,col);
                columns.add(col==0?Boolean.TRUE.equals(v):v==null?"":String.valueOf(v));
            }
            rules.add(columns);
        }
        state.put("rules",rules);state.put("intruderPointers",intruderPointerFilter());
        state.put("workflow",WorkflowTokenRules.workflowJson(tokens));
        return MiniJson.stringify(state);
    }

    public void restoreProjectSettings(String json){
        if(json==null||json.isBlank())return;
        Map<String,Object> saved=jsonObject(MiniJson.parse(json));
        Object version=saved.get("version");
        if(!(version instanceof MiniJson.NumberLiteral n)||!n.value().equals("1"))
            throw new IllegalArgumentException("設定ファイルのバージョンが不正です");
        if(!(saved.get("enabled") instanceof Boolean enabled))
            throw new IllegalArgumentException("有効状態が不正です");
        LinkedHashMap<String,ProfileDraft> profiles=new LinkedHashMap<>();
        for(var entry:jsonObject(saved.get("profiles")).entrySet()){
            String name=entry.getKey();
            if(!name.matches("[A-Za-z0-9_-]{1,40}"))throw new IllegalArgumentException("プロファイル名が不正です");
            Map<String,Object> data=jsonObject(entry.getValue());
            ProfileDraft d=new ProfileDraft();
            d.alg=AesCodec.Algorithm.valueOf(jsonString(data,"algorithm"));
            d.cs=jsonString(data,"charset");d.key=jsonString(data,"key");d.iv=jsonString(data,"iv");
            d.keyFmt=AesCodec.Format.valueOf(jsonString(data,"keyFormat"));
            d.ivFmt=AesCodec.Format.valueOf(jsonString(data,"ivFormat"));
            d.enc=AesCodec.Encoding.valueOf(jsonString(data,"encoding"));
            profiles.put(name,d);
        }
        if(!profiles.containsKey("default"))throw new IllegalArgumentException("defaultプロファイルがありません");
        Object list=saved.get("rules");
        if(!(list instanceof List<?> rows)||rows.size()>500)
            throw new IllegalArgumentException("APIルールが不正です");
        List<Object[]> restored=new ArrayList<>();
        for(Object item:rows){
            if(!(item instanceof List<?> cols)||cols.size()!=12||!(cols.get(0) instanceof Boolean))
                throw new IllegalArgumentException("APIルールの列が不正です");
            Object[] values=new Object[12];values[0]=cols.get(0);
            for(int j=1;j<12;j++){
                if(!(cols.get(j) instanceof String value))throw new IllegalArgumentException("APIルールの値が不正です");
                values[j]=value;
            }
            restored.add(values);
        }
        String pointers=jsonString(saved,"intruderPointers");
        String workflowJson=saved.containsKey("workflow")?jsonString(saved,"workflow"):
            "{\"tokenRules\":[]}";
        List<WorkflowTokenRules.Token> workflow;
        BridgeConfig cfg;
        try{
            workflow=WorkflowTokenRules.parseWorkflow(workflowJson);
            cfg=validateRestored(profiles,restored,workflow);
        }catch(RuntimeException workflowFailure){
            // If the crypto settings are also broken this second validation throws, as it should.
            cfg=validateRestored(profiles,restored,List.of());
            workflow=List.of();
            warningSink.accept("ワークフロー設定を復元できなかったため、暗号設定だけを復元しました: "
                +BridgeEngine.safeError(workflowFailure));
        }
        // Every field is parsed and validated before mutating any UI or engine state.
        loading=true;detailLoading=true;
        try{
            drafts.clear();drafts.putAll(profiles);selectedName="default";
            profileNames.removeAllItems();decoderProfile.removeAllItems();
            for(String name:profiles.keySet()){profileNames.addItem(name);decoderProfile.addItem(name);}
            profileNames.setSelectedItem("default");decoderProfile.setSelectedItem("default");
            rulesModel.setRowCount(0);
            for(Object[] values:restored)rulesModel.addRow(values);
            intruderPointers.setText(pointers);
            workflowPanel.load(workflow);
        }finally{detailLoading=false;loading=false;}
        load(profiles.get("default"));
        updateProfileEditors();
        if(rulesModel.getRowCount()>0)rulesTable.setRowSelectionInterval(0,0);
        onApply.accept(enabled?cfg:null);
        workflowRuntime.configure(workflow,enabled);
        active=enabled?cfg:null;lastAppliedSettings=json;dirty=false;updateState();
    }

    private static BridgeConfig validateRestored(Map<String,ProfileDraft> profiles,List<Object[]> rows,
                                                 List<WorkflowTokenRules.Token> workflow){
        List<BridgeRule> activeRules=new ArrayList<>();Set<String> used=new LinkedHashSet<>();
        for(Object[] cells:rows){
            if(!Boolean.TRUE.equals(cells[0]))continue;
            BridgeRule r=new BridgeRule(true,(String)cells[1],(String)cells[2],(String)cells[3],
                (String)cells[4],(String)cells[5],PayloadTransform.Location.valueOf((String)cells[6]),
                (String)cells[7],PayloadTransform.Location.valueOf((String)cells[9]),(String)cells[10],
                (String)cells[8],(String)cells[11]);
            activeRules.add(r);
            if(r.requestLocation!=PayloadTransform.Location.NONE)used.add(r.requestProfile);
            if(r.responseLocation!=PayloadTransform.Location.NONE)used.add(r.responseProfile);
        }
        if(activeRules.isEmpty())throw new IllegalArgumentException("有効なAPIルールがありません");
        used.addAll(WorkflowTokenRules.referencedProfiles(workflow));
        Map<String,AesCodec> codecs=new LinkedHashMap<>();
        for(String name:used){
            ProfileDraft d=profiles.get(name);
            if(d==null)throw new IllegalArgumentException("暗号プロファイルがありません: "+name);
            codecs.put(name,d.build());
        }
        return new BridgeConfig(codecs,activeRules);
    }

    private static Map<String,Object> jsonObject(Object object){
        if(!(object instanceof Map<?,?> map))throw new IllegalArgumentException("保存設定の形式が不正です");
        Map<String,Object> result=new LinkedHashMap<>();
        for(var entry:map.entrySet()){
            if(!(entry.getKey() instanceof String name))throw new IllegalArgumentException("保存設定のキーが不正です");
            result.put(name,entry.getValue());
        }
        return result;
    }
    private static String jsonString(Map<String,Object> source,String key){
        if(!(source.get(key) instanceof String value))throw new IllegalArgumentException("保存設定が不正です: "+key);
        return value;
    }

    private JComponent profilesTab(){

        JPanel root=new JPanel(new BorderLayout(8,8));root.setBorder(BorderFactory.createEmptyBorder(14,14,14,14));

        JPanel bar=new JPanel(new FlowLayout(FlowLayout.LEFT));bar.add(new JLabel("プロファイル"));bar.add(profileNames);

        JButton add=new JButton("追加"),copy=new JButton("複製"),remove=new JButton("削除");bar.add(add);bar.add(copy);bar.add(remove);

        add.addActionListener(e->addProfile(false));copy.addActionListener(e->addProfile(true));remove.addActionListener(e->removeProfile());root.add(bar,BorderLayout.NORTH);

        JPanel form=new JPanel(new GridBagLayout());GridBagConstraints g=new GridBagConstraints();g.insets=new Insets(8,7,8,7);g.anchor=GridBagConstraints.WEST;g.fill=GridBagConstraints.HORIZONTAL;

        Object[][] fields={{"暗号方式",algorithm},{"文字コード",charset},{"鍵",key},{"鍵形式",keyFormat},{"IV / nonce",iv},{"IV形式",ivFormat},{"暗号文形式",encoding}};

        for(int i=0;i<fields.length;i++){g.gridy=i;g.gridx=0;g.weightx=0;form.add(new JLabel((String)fields[i][0]),g);g.gridx=1;g.weightx=1;form.add((Component)fields[i][1],g);}

        JCheckBox show=new JCheckBox("鍵・IVを表示");char echo=key.getEchoChar();show.addActionListener(e->{key.setEchoChar(show.isSelected()?(char)0:echo);iv.setEchoChar(show.isSelected()?(char)0:echo);});g.gridx=1;g.gridy=7;form.add(show,g);

        JPanel middle=new JPanel(new BorderLayout());middle.add(form,BorderLayout.NORTH);

        JPanel upper=new JPanel(new BorderLayout());root.remove(bar);upper.add(bar,BorderLayout.NORTH);upper.add(middle,BorderLayout.CENTER);root.add(upper,BorderLayout.NORTH);

        return root;

    }

    private void addProfile(boolean copy){String n=JOptionPane.showInputDialog(main,"プロファイル名");if(n==null)return;n=n.trim();if(!n.matches("[A-Za-z0-9_-]{1,40}")||drafts.containsKey(n)){JOptionPane.showMessageDialog(main,"名前が不正または重複しています");return;}saveCurrent();drafts.put(n,copy?drafts.get(selectedName).copy():new ProfileDraft());profileNames.addItem(n);decoderProfile.addItem(n);profileNames.setSelectedItem(n);updateProfileEditors();markDirty();}

    private void removeProfile(){if(selectedName.equals("default")){JOptionPane.showMessageDialog(main,"defaultは削除できません");return;}

        for(int r=0;r<rulesModel.getRowCount();r++)if(selectedName.equals(rulesModel.getValueAt(r,8))||selectedName.equals(rulesModel.getValueAt(r,11))){JOptionPane.showMessageDialog(main,"APIルールで参照されています。参照を変更してから削除してください");return;}
        if(WorkflowTokenRules.referencedProfiles(workflowPanel.tokens()).contains(selectedName)){
            JOptionPane.showMessageDialog(main,"ワークフローで参照されています。参照を変更してから削除してください");return;
        }

        if(JOptionPane.showConfirmDialog(main,"削除しますか？","削除",JOptionPane.OK_CANCEL_OPTION)!=JOptionPane.OK_OPTION)return;

        String old=selectedName;profileNames.setSelectedItem("default");drafts.remove(old);profileNames.removeItem(old);decoderProfile.removeItem(old);updateProfileEditors();markDirty();

    }

    private void moveRule(int direction){
        if(rulesTable.isEditing()&&!rulesTable.getCellEditor().stopCellEditing())return;
        int row=rulesTable.getSelectedRow();
        if(row<0)return;
        int target=row+direction;
        if(target<0||target>=rulesModel.getRowCount())return;
        rulesModel.moveRow(row,row,target);
        rulesTable.setRowSelectionInterval(target,target);
        loadRuleDetails();
        markDirty();
    }

    private JComponent rulesTab(){JPanel p=new JPanel(new BorderLayout(8,8));p.setBorder(BorderFactory.createEmptyBorder(10,10,10,10));

        JPanel detail=new JPanel(new GridLayout(1,2,8,0));detail.add(ruleSide("リクエスト",requestLocation,requestSelector,requestProfile));detail.add(ruleSide("レスポンス",responseLocation,responseSelector,responseProfile));

        p.add(new JScrollPane(rulesTable),BorderLayout.CENTER);
        JPanel bottom=new JPanel(new BorderLayout());
        bottom.add(detail,BorderLayout.NORTH);
        JPanel buttons=new JPanel(new FlowLayout(FlowLayout.LEFT));

        JButton add=new JButton("追加"),copy=new JButton("複製"),remove=new JButton("削除"),up=new JButton("↑"),down=new JButton("↓");

        up.addActionListener(e->moveRule(-1));
        down.addActionListener(e->moveRule(1));
        add.addActionListener(e->{rulesModel.addRow(new Object[]{false,"","https","443","POST","^/api/","JSON_FIELD","/data",selectedName,"JSON_FIELD","/data",selectedName});rulesTable.setRowSelectionInterval(rulesModel.getRowCount()-1,rulesModel.getRowCount()-1);});

        copy.addActionListener(e->{int r=rulesTable.getSelectedRow();if(r<0)return;Object[] v=new Object[12];for(int c=0;c<12;c++)v[c]=rulesModel.getValueAt(r,c);v[0]=false;rulesModel.addRow(v);rulesTable.setRowSelectionInterval(rulesModel.getRowCount()-1,rulesModel.getRowCount()-1);});

        remove.addActionListener(e->{int r=rulesTable.getSelectedRow();if(r>=0&&JOptionPane.showConfirmDialog(main,"削除しますか？","削除",JOptionPane.OK_CANCEL_OPTION)==JOptionPane.OK_OPTION)rulesModel.removeRow(r);});


        for(JButton b:new JButton[]{add,copy,remove,up,down})buttons.add(b);
        JPanel intruder=new JPanel(new FlowLayout(FlowLayout.LEFT));
        intruder.add(new JLabel("Intruder対象"));intruder.add(intruderPointers);
        JPanel controls=new JPanel(new BorderLayout());
        controls.add(buttons,BorderLayout.NORTH);controls.add(intruder,BorderLayout.SOUTH);
        bottom.add(controls,BorderLayout.SOUTH);

        p.add(bottom,BorderLayout.SOUTH);return p;

    }

    private JComponent decoderTab(){JPanel p=new JPanel(new BorderLayout(8,8));p.setBorder(BorderFactory.createEmptyBorder(10,10,10,10));JPanel top=new JPanel(new FlowLayout(FlowLayout.LEFT));top.add(new JLabel("プロファイル"));top.add(decoderProfile);

        JButton enc=new JButton("暗号化"),dec=new JButton("復号"),clear=new JButton("クリア");top.add(enc);top.add(dec);top.add(clear);

        enc.addActionListener(e->{lastEditedPlain=true;convertNow(true);});dec.addActionListener(e->{lastEditedPlain=false;convertNow(true);});clear.addActionListener(e->{revision.incrementAndGet();debounce.stop();syncing=true;try{plaintext.setText("");ciphertext.setText("");decoderStatus.setText("入力をクリアしました");}finally{syncing=false;}});p.add(top,BorderLayout.NORTH);

        JSplitPane split=new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,editorPanel("平文",plaintext),editorPanel("暗号文",ciphertext));split.setResizeWeight(0.5);p.add(split);return p;

    }

    private JComponent workflowTab(){
        return (JComponent)workflowPanel.component();
    }

    private JComponent editorPanel(String title,JTextArea area){JPanel p=new JPanel(new BorderLayout(4,4));JPanel head=new JPanel(new BorderLayout());head.add(new JLabel(title));JButton copy=new JButton("コピー");copy.addActionListener(e->{try{Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(area.getText()),null);}catch(RuntimeException ex){decoderStatus.setText("クリップボードへコピーできません");}});head.add(copy,BorderLayout.EAST);p.add(head,BorderLayout.NORTH);p.add(new JScrollPane(area));return p;}

    private void queueDecoder(){if(closed||loading||syncing)return;revision.incrementAndGet();setOutput(lastEditedPlain,"");decoderStatus.setText("変換待ち…");debounce.restart();}

    void convertNow(boolean explicit){

        if(closed||loading||syncing)return;debounce.stop();saveCurrent();long ticket=revision.incrementAndGet();boolean enc=lastEditedPlain;

        String input=(enc?plaintext:ciphertext).getText(),name=(String)decoderProfile.getSelectedItem();

        if(!explicit&&input.isEmpty()){setOutput(enc,"");decoderStatus.setText("入力待ち");return;}

        if(input.length()>2_000_000){setOutput(enc,"");decoderStatus.setText("入力は200万文字以内にしてください");return;}

        AesCodec codec;try{ProfileDraft d=drafts.get(name);if(d==null)throw new IllegalArgumentException("プロファイルがありません");codec=d.build();}catch(RuntimeException ex){setOutput(enc,"");decoderStatus.setText("入力設定エラー: "+BridgeEngine.safeError(ex));return;}

        setOutput(enc,"");decoderStatus.setText("変換中…");

        worker.execute(()->{String result,error=null;try{result=enc?codec.encrypt(input):codec.decrypt(input);}catch(RuntimeException ex){result="";error=BridgeEngine.safeError(ex);}String value=result,problem=error;

            SwingUtilities.invokeLater(()->{
                if(closed||ticket!=revision.get())return;
                setOutput(enc,value);
                decoderStatus.setText(problem==null?"":"変換失敗: "+problem);
                if(explicit&&problem!=null)JOptionPane.showMessageDialog(main,problem,"変換失敗",JOptionPane.ERROR_MESSAGE);
            });});

    }

    private void setOutput(boolean enc,String s){syncing=true;try{(enc?ciphertext:plaintext).setText(s);(enc?ciphertext:plaintext).setCaretPosition(0);}finally{syncing=false;}}

    private static void listen(JTextComponent c,Runnable r){c.getDocument().addDocumentListener(new DocumentListener(){public void insertUpdate(DocumentEvent e){r.run();}public void removeUpdate(DocumentEvent e){r.run();}public void changedUpdate(DocumentEvent e){r.run();}});}

    @Override public void close(){closed=true;revision.incrementAndGet();worker.shutdownNow();edt(()->{debounce.stop();loading=true;syncing=true;key.setText("");iv.setText("");plaintext.setText("");ciphertext.setText("");drafts.clear();active=null;});}

}
