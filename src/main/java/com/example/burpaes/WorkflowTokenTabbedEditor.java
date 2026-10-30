package com.example.burpaes;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;

/** Three independent modal windows: Token Editor -> Scope Editor -> History. */
final class WorkflowTokenTabbedEditor {
    @FunctionalInterface interface Commit {
        void save(WorkflowTokenRules.Token token);
    }
    private record Profile(String name,String label){
        @Override public String toString(){return label;}
    }
    private final Component parent;
    private final Supplier<BridgeConfig> crypto;
    private final Supplier<List<String>> cryptoProfileNames;
    private final WorkflowHistorySource history;
    private final Commit commit;
    private final JDialog dialog;
    private final JDialog scopeDialog;
    private final JPanel historyPanel;
    private JDialog historyDialog;
    private final JTextField name=new JTextField(28);
    private final JComboBox<Profile> decrypt=new JComboBox<>(),encrypt=new JComboBox<>();
    private final List<WorkflowTokenRules.Scope> takes=new ArrayList<>(),updates=new ArrayList<>();
    private final DefaultTableModel takeModel=scopeModel(),updateModel=scopeModel();
    private final JTable takeTable=new JTable(takeModel),updateTable=new JTable(updateModel);
    private final JComboBox<String> protocol=new JComboBox<>(new String[]{"https","http","*"});
    private final JTextField host=new JTextField(33),port=new JTextField(10),file=new JTextField(45);
    private final JTextField tokenRegex=new JTextField(45);
    private final JLabel regexStatus=new JLabel(" ");
    private final JTextField historyFilter=new JTextField(40);
    private final JCheckBox inScopeOnly=new JCheckBox("Scope内のみ",true);
    private final JCheckBox highlightedOnly=new JCheckBox("ハイライトのみ",true);
    private final JComboBox<String> hostFilter=new JComboBox<>(new String[]{WorkflowHistoryFilter.ALL});
    private final JComboBox<String> methodFilter=new JComboBox<>(new String[]{WorkflowHistoryFilter.ALL});
    private final JComboBox<String> statusFilter=new JComboBox<>(WorkflowHistoryFilter.STATUS);
    private final DefaultTableModel historyModel=WorkflowHistoryTable.model();
    private final JTable historyTable=new JTable(historyModel);
    private final TableRowSorter<DefaultTableModel> historySorter=new TableRowSorter<>(historyModel);
    private final JTextArea requestArea=viewer(),responseArea=viewer();
    private final JTabbedPane messageTabs=new JTabbedPane();
    private final JLabel historyStatus=new JLabel(" ");
    private final AtomicInteger previewGeneration=new AtomicInteger();
    private final Map<String,WorkflowHistorySource.Item> newlyPicked=new LinkedHashMap<>();
    private List<WorkflowHistorySource.Item> loaded=List.of();
    private WorkflowSelection.View currentRequest,currentResponse;
    private WorkflowTokenRules.Scope editingScope;
    private int editingIndex=-1;
    private boolean takeMode=true;
    private boolean loadedOnce;
    private final WorkflowTokenRules.Token original;
    private final String tokenId,variable;

    static void open(Component parent,Supplier<BridgeConfig> crypto,Supplier<List<String>> cryptoProfileNames,
                     WorkflowHistorySource history,
                     WorkflowTokenRules.Token existing,int serial,Commit commit){
        new WorkflowTokenTabbedEditor(parent,crypto,cryptoProfileNames,history,existing,serial,commit).dialog.setVisible(true);
    }
    private WorkflowTokenTabbedEditor(Component parent,Supplier<BridgeConfig> crypto,
                                      Supplier<List<String>> cryptoProfileNames,WorkflowHistorySource history,
                                      WorkflowTokenRules.Token existing,int serial,Commit commit){
        this.parent=parent;this.crypto=crypto;this.cryptoProfileNames=cryptoProfileNames;
        this.history=history;this.commit=commit;this.original=existing;
        tokenId=existing==null?WorkflowTokenRules.newId():existing.id();
        variable=existing==null?"token"+serial:existing.variable();
        name.setText(existing==null?"Token "+serial:existing.name());
        if(existing!=null){takes.addAll(existing.take());updates.addAll(existing.update());}
        fillProfiles(decrypt,existing==null?WorkflowTokenRules.AUTO:existing.decryptRule());
        fillProfiles(encrypt,existing==null?WorkflowTokenRules.AUTO:existing.encryptRule());
        dialog=new JDialog(SwingUtilities.getWindowAncestor(parent),"Token Editor",Dialog.ModalityType.APPLICATION_MODAL);
        scopeDialog=new JDialog(dialog,"Scope Editor",Dialog.ModalityType.APPLICATION_MODAL);
        historyPanel=historyPage();
        dialog.setContentPane(tokenPage());
        scopeDialog.setContentPane(scopePage());
        dialog.setSize(1050,690);dialog.setMinimumSize(new Dimension(820,530));
        scopeDialog.setSize(850,480);scopeDialog.setMinimumSize(new Dimension(680,400));
        dialog.setLocationRelativeTo(parent);
        refreshScopes();
    }
    private void fillProfiles(JComboBox<Profile> box,String selected){
        box.addItem(new Profile(WorkflowTokenRules.AUTO,"自動 (APIルール)"));
        box.addItem(new Profile(WorkflowTokenRules.NONE,"暗号なし"));
        for(String p:cryptoProfileNames.get())
            if(!p.equals(WorkflowTokenRules.AUTO)&&!p.equals(WorkflowTokenRules.NONE))box.addItem(new Profile(p,p));
        boolean found=false;
        for(int i=0;i<box.getItemCount();i++)if(box.getItemAt(i).name().equals(selected)){
            box.setSelectedIndex(i);found=true;break;
        }
        if(!found)box.addItem(new Profile(selected,selected+" (未登録)"));
    }
    private static String profile(JComboBox<Profile> box){
        Profile selected=(Profile)box.getSelectedItem();return selected==null?WorkflowTokenRules.AUTO:selected.name();
    }
    private static DefaultTableModel scopeModel(){
        return new DefaultTableModel(new String[]{"Protocol","Host or IP range","Port","File","Token"},0){
            @Override public boolean isCellEditable(int row,int column){return false;}
        };
    }
    private JPanel tokenPage(){
        JPanel page=new JPanel(new BorderLayout(8,8));
        page.setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        JPanel top=new JPanel(new BorderLayout(5,0));
        top.add(new JLabel("Name"),BorderLayout.WEST);top.add(name,BorderLayout.CENTER);
        page.add(top,BorderLayout.NORTH);
        JPanel takePanel=scopeSection("Take Token Response",true,takeTable,decrypt,"DecryptRule");
        JPanel updatePanel=scopeSection("Update Token Response",false,updateTable,encrypt,"EncryptRule");
        JSplitPane split=new JSplitPane(JSplitPane.VERTICAL_SPLIT,takePanel,updatePanel);
        split.setResizeWeight(0.5);page.add(split,BorderLayout.CENTER);
        JButton cancel=new JButton("Cancel"),save=new JButton("Save");
        cancel.addActionListener(e->dialog.dispose());
        save.addActionListener(e->safely(()->{
            WorkflowTokenRules.Token built=new WorkflowTokenRules.Token(tokenId,name.getText().trim(),variable,
                original==null||original.enabled(),profile(decrypt),profile(encrypt),takes,updates);
            commit.save(built);
            dialog.dispose();
        }));
        JPanel controls=new JPanel(new FlowLayout(FlowLayout.RIGHT,5,0));
        controls.add(cancel);controls.add(save);page.add(controls,BorderLayout.SOUTH);
        return page;
    }
    private JPanel scopeSection(String title,boolean take,JTable table,JComboBox<Profile> box,String profileTitle){
        JPanel group=new JPanel(new BorderLayout(5,5));group.setBorder(BorderFactory.createTitledBorder(title));
        JPanel header=new JPanel(new FlowLayout(FlowLayout.LEFT,5,0));
        JButton add=new JButton("Add"),edit=new JButton("Edit"),remove=new JButton("Remove");
        add.addActionListener(e->openScope(take,-1));
        edit.addActionListener(e->{int row=table.getSelectedRow();if(row>=0)openScope(take,table.convertRowIndexToModel(row));});
        remove.addActionListener(e->{int row=table.getSelectedRow();if(row>=0){
            (take?takes:updates).remove(table.convertRowIndexToModel(row));refreshScopes();
        }});
        header.add(add);header.add(edit);header.add(remove);
        header.add(new JLabel(profileTitle));header.add(box);
        group.add(header,BorderLayout.NORTH);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(Math.max(25,table.getRowHeight()));
        int[] widths={80,180,65,215,350};
        for(int i=0;i<widths.length;i++)table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        group.add(new JScrollPane(table),BorderLayout.CENTER);
        table.addMouseListener(new java.awt.event.MouseAdapter(){
            @Override public void mouseClicked(java.awt.event.MouseEvent e){
                if(e.getClickCount()==2){int row=table.getSelectedRow();if(row>=0)openScope(take,table.convertRowIndexToModel(row));}
            }
        });
        return group;
    }
    private void refreshScopes(){
        fillScopeTable(takeModel,takes);fillScopeTable(updateModel,updates);
    }
    private static void fillScopeTable(DefaultTableModel model,List<WorkflowTokenRules.Scope> rows){
        model.setRowCount(0);
        for(WorkflowTokenRules.Scope r:rows)model.addRow(new Object[]{
            r.protocol(),r.host(),r.port(),r.file(),r.token()});
    }
    private JPanel scopePage(){
        JPanel page=new JPanel(new BorderLayout(8,8));
        page.setBorder(BorderFactory.createEmptyBorder(16,16,12,16));
        JPanel form=new JPanel(new GridBagLayout());GridBagConstraints c=new GridBagConstraints();
        c.insets=new Insets(6,8,6,8);c.anchor=GridBagConstraints.WEST;
        c.fill=GridBagConstraints.HORIZONTAL;
        addField(form,c,0,"Protocol",protocol);
        addField(form,c,1,"Host or IP range",host);
        addField(form,c,2,"Port",port);
        addField(form,c,3,"File",file);
        addField(form,c,4,"Token",tokenRegex);
        JButton getRegex=new JButton("Get Regex");
        getRegex.addActionListener(e->openHistory());
        c.gridx=1;c.gridy=5;c.weightx=1;form.add(getRegex,c);
        c.gridy=6;form.add(regexStatus,c);
        page.add(form,BorderLayout.NORTH);
        JButton cancel=new JButton("Cancel"),save=new JButton("OK");
        cancel.addActionListener(e->showTokenPage());
        save.addActionListener(e->safely(()->{
            WorkflowTokenRules.Scope old=editingScope;
            WorkflowTokenRules.Scope scope=new WorkflowTokenRules.Scope(
                String.valueOf(protocol.getSelectedItem()),host.getText().strip(),port.getText().strip(),
                file.getText().strip(),tokenRegex.getText(),
                old!=null?old.source():(takeMode?"RESPONSE_BODY_REGEX":""),
                old!=null?old.target():(takeMode?"":"BODY_REGEX"),
                old==null?"":old.selector(),old==null?1:old.group(),
                old==null?"":old.historyId());
            List<WorkflowTokenRules.Scope> target=takeMode?takes:updates;
            if(editingIndex>=0)target.set(editingIndex,scope);else target.add(scope);
            refreshScopes();showTokenPage();
        }));
        JPanel buttons=new JPanel(new FlowLayout(FlowLayout.RIGHT,5,0));
        buttons.add(cancel);buttons.add(save);
        page.add(buttons,BorderLayout.SOUTH);return page;
    }
    private static void addField(JPanel panel,GridBagConstraints c,int row,String label,Component component){
        c.gridy=row;c.gridx=0;c.weightx=0;panel.add(new JLabel(label),c);
        c.gridx=1;c.weightx=1;panel.add(component,c);
    }
    private void openScope(boolean take,int index){
        takeMode=take;editingIndex=index;
        editingScope=index<0?null:(take?takes:updates).get(index);
        WorkflowTokenRules.Scope old=editingScope;
        protocol.setSelectedItem(old==null?"https":old.protocol());
        host.setText(old==null?"":old.host());port.setText(old==null?"443":old.port());
        file.setText(old==null?"":old.file());tokenRegex.setText(old==null?"":old.token());
        regexStatus.setText(" ");
        scopeDialog.setLocationRelativeTo(dialog);
        scopeDialog.setVisible(true);
    }
    private void showTokenPage(){scopeDialog.setVisible(false);}
    private JPanel historyPage(){
        JPanel page=new JPanel(new BorderLayout(7,7));
        page.setBorder(BorderFactory.createEmptyBorder(8,8,8,8));
        JPanel searchBar=new JPanel(new BorderLayout(6,0));
        searchBar.add(new JLabel("検索"),BorderLayout.WEST);searchBar.add(historyFilter,BorderLayout.CENTER);
        JButton reload=new JButton("更新");searchBar.add(reload,BorderLayout.EAST);
        JPanel filters=new JPanel(new BorderLayout(0,6));filters.add(searchBar,BorderLayout.NORTH);
        JPanel selectors=new JPanel(new FlowLayout(FlowLayout.LEFT,7,0));
        selectors.add(inScopeOnly);selectors.add(highlightedOnly);
        selectors.add(new JLabel("Host"));selectors.add(hostFilter);
        selectors.add(new JLabel("Method"));selectors.add(methodFilter);
        selectors.add(new JLabel("Status"));selectors.add(statusFilter);
        filters.add(selectors,BorderLayout.CENTER);page.add(filters,BorderLayout.NORTH);
        historyTable.setRowSorter(historySorter);
        historyTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        WorkflowHistoryTable.configure(historyTable,()->loaded);
        messageTabs.addTab("Request",new JScrollPane(requestArea));
        messageTabs.addTab("Response",new JScrollPane(responseArea));
        JSplitPane split=new JSplitPane(JSplitPane.VERTICAL_SPLIT,new JScrollPane(historyTable),messageTabs);
        split.setResizeWeight(0.42);page.add(split,BorderLayout.CENTER);
        JButton cancel=new JButton("Cancel"),ok=new JButton("OK");
        cancel.addActionListener(e->historyDialog.setVisible(false));
        ok.addActionListener(e->safely(this::takeHighlightedValue));
        JPanel actions=new JPanel(new FlowLayout(FlowLayout.RIGHT,6,0));actions.add(cancel);actions.add(ok);
        JPanel bottom=new JPanel(new BorderLayout());bottom.add(historyStatus,BorderLayout.WEST);
        bottom.add(actions,BorderLayout.EAST);page.add(bottom,BorderLayout.SOUTH);
        historyFilter.getDocument().addDocumentListener(new DocumentListener(){
            @Override public void insertUpdate(DocumentEvent e){filter();}
            @Override public void removeUpdate(DocumentEvent e){filter();}
            @Override public void changedUpdate(DocumentEvent e){filter();}
        });
        inScopeOnly.addActionListener(e->filter());
        highlightedOnly.addActionListener(e->filter());
        hostFilter.addActionListener(e->filter());
        methodFilter.addActionListener(e->filter());
        statusFilter.addActionListener(e->filter());
        reload.addActionListener(e->loadHistory());
        historyTable.getSelectionModel().addListSelectionListener(e->{
            if(!e.getValueIsAdjusting())previewHistory();
        });
        return page;
    }
    private void filter(){
        String term=historyFilter.getText(),host=(String)hostFilter.getSelectedItem();
        String method=(String)methodFilter.getSelectedItem(),status=(String)statusFilter.getSelectedItem();
        boolean scopeOnly=inScopeOnly.isSelected();
        historySorter.setRowFilter(new RowFilter<>(){
            @Override public boolean include(Entry<? extends DefaultTableModel,? extends Integer> row){
                int index=row.getIdentifier();
                return index>=0&&index<loaded.size()
                    &&WorkflowHistoryFilter.matches(loaded.get(index),term,scopeOnly,
                        highlightedOnly.isSelected(),
                        host==null?WorkflowHistoryFilter.ALL:host,
                        method==null?WorkflowHistoryFilter.ALL:method,
                        status==null?WorkflowHistoryFilter.ALL:status);
            }
        });
        historyStatus.setText(historyTable.getRowCount()+" / "+loaded.size()+"件");
    }
    private void openHistory(){
        historyTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        messageTabs.setEnabledAt(1,takeMode);
        messageTabs.setSelectedIndex(takeMode?1:0);
        if(!loadedOnce)loadHistory();
        previewHistory();
        showHistoryWindow(scopeDialog);
    }
    private void showHistoryWindow(JDialog owner){
        if(historyDialog!=null)historyDialog.dispose();
        historyDialog=new JDialog(owner,"History",Dialog.ModalityType.APPLICATION_MODAL);
        historyDialog.setContentPane(historyPanel);
        historyDialog.setSize(1200,760);
        historyDialog.setMinimumSize(new Dimension(850,520));
        historyDialog.setLocationRelativeTo(owner);
        historyDialog.setVisible(true);
    }
    private void loadHistory(){
        historyStatus.setText("読込中…");
        loadedOnce=true;
        new SwingWorker<List<WorkflowHistorySource.Item>,Void>(){
            @Override protected List<WorkflowHistorySource.Item> doInBackground(){return List.copyOf(history.recent());}
            @Override protected void done(){
                if(!dialog.isDisplayable())return;
                try{
                    loaded=get();historyModel.setRowCount(0);
                    for(WorkflowHistorySource.Item item:loaded)
                        WorkflowHistoryTable.add(historyModel,item);
                    TreeSet<String> hosts=new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
                    TreeSet<String> methods=new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
                    for(WorkflowHistorySource.Item item:loaded){hosts.add(item.host());methods.add(item.method());}
                    WorkflowHistoryFilter.choices(hostFilter,hosts);
                    WorkflowHistoryFilter.choices(methodFilter,methods);
                    filter();
                }catch(Exception failure){historyStatus.setText("History: "+failure.getMessage());}
            }
        }.execute();
    }
    private void previewHistory(){
        int generation=previewGeneration.incrementAndGet();
        int selected=historyTable.getSelectedRow();
        currentRequest=null;currentResponse=null;
        requestArea.setText("");responseArea.setText("");
        if(selected<0)return;
        int row=historyTable.convertRowIndexToModel(selected);
        if(row<0||row>=loaded.size())return;
        WorkflowHistorySource.Item item=loaded.get(row);
        requestArea.setText("読込中…");
        // Snapshot Swing selections/config on the EDT; workers only load messages.
        String selectedProfile=takeMode?profile(decrypt):profile(encrypt);
        boolean isTake=takeMode;
        BridgeConfig cfg=crypto.get();
        new SwingWorker<WorkflowSelection.View[],Void>(){
            @Override protected WorkflowSelection.View[] doInBackground(){
                WorkflowHistorySource.Exchange exchange=item.open();
                WorkflowSelection.View req=WorkflowSelection.request(exchange.request(),cfg,
                    isTake?WorkflowTokenRules.AUTO:selectedProfile);
                WorkflowSelection.View res=WorkflowSelection.response(exchange.response(),exchange.request(),cfg,
                    isTake?selectedProfile:WorkflowTokenRules.AUTO);
                return new WorkflowSelection.View[]{req,res};
            }
            @Override protected void done(){
                if(!dialog.isDisplayable()||generation!=previewGeneration.get())return;
                try{
                    WorkflowSelection.View[] views=get();currentRequest=views[0];currentResponse=views[1];
                    requestArea.setText(currentRequest.text());responseArea.setText(currentResponse.text());
                    requestArea.setCaretPosition(0);responseArea.setCaretPosition(0);
                }catch(Exception failure){
                    requestArea.setText("表示できません: "+failure.getMessage());
                    historyStatus.setText("表示できません: "+failure.getMessage());
                }
            }
        }.execute();
    }
    private void takeHighlightedValue(){
        int view=historyTable.getSelectedRow();
        if(view<0)throw new IllegalArgumentException("Historyから通信を選択してください");
        int index=historyTable.convertRowIndexToModel(view);
        if(index<0||index>=loaded.size())throw new IllegalArgumentException("通信をもう一度選択してください");
        boolean response=messageTabs.getSelectedIndex()==1;
        if(!takeMode&&response)throw new IllegalArgumentException("更新する値はRequestから選択してください");
        WorkflowSelection.View displayed=response?currentResponse:currentRequest;
        JTextArea area=response?responseArea:requestArea;
        if(displayed==null)throw new IllegalArgumentException("通信の読込が終わるまでお待ちください");
        WorkflowSelection.Rule selection=displayed.select(area.getSelectionStart(),area.getSelectionEnd());
        WorkflowHistorySource.Item item=loaded.get(index);
        WorkflowTokenRules.Scope scope=WorkflowTokenRules.picked(item.open().request(),selection,
            Integer.toString(item.id()));
        editingScope=scope;
        newlyPicked.put(scope.historyId(),item);
        protocol.setSelectedItem(scope.protocol());host.setText(scope.host());port.setText(scope.port());
        file.setText(scope.file());tokenRegex.setText(scope.token());
        regexStatus.setText("選択: "+selection.sample().substring(0,Math.min(65,selection.sample().length())));
        historyDialog.setVisible(false);
    }
    private static JTextArea viewer(){
        JTextArea text=new JTextArea();text.setEditable(false);
        text.setFont(new Font(Font.MONOSPACED,Font.PLAIN,13));text.setLineWrap(false);
        return text;
    }
    private void safely(Runnable action){
        try{action.run();}catch(RuntimeException failure){
            JOptionPane.showMessageDialog(dialog,failure.getMessage(),"Token Editor",JOptionPane.ERROR_MESSAGE);
        }
    }
}
