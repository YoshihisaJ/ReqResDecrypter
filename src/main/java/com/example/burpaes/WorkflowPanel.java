package com.example.burpaes;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.BoxLayout;
import javax.swing.table.DefaultTableModel;

/** The workflow list required by the product: Enabled / Name / Current and eight actions. */
final class WorkflowPanel {
    private final JPanel root=new JPanel(new BorderLayout(8,8));
    private final DefaultTableModel model=new DefaultTableModel(new String[]{"Enabled","Name","Current"},0){
        @Override public Class<?> getColumnClass(int column){return column==0?Boolean.class:String.class;}
        @Override public boolean isCellEditable(int row,int column){return column==0;}
    };
    private final JTable table=new JTable(model);
    private final JLabel activity=new JLabel("Session action: 未実行");
    private final JLabel macroActivity=new JLabel("Macro途中処理: 未開始");
    private final Supplier<BridgeConfig> crypto;
    private final Supplier<List<String>> profiles;
    private final WorkflowRuntime runtime;
    private final Consumer<List<WorkflowTokenRules.Token>> changed;
    private List<WorkflowTokenRules.Token> tokens=new ArrayList<>();
    private WorkflowHistorySource history=List::of;
    private Map<String,String> current=Map.of();
    private boolean loading;

    WorkflowPanel(Component parent,Supplier<BridgeConfig> crypto,Supplier<List<String>> profiles,
                  WorkflowRuntime runtime,Consumer<List<WorkflowTokenRules.Token>> changed){
        this.crypto=crypto;this.profiles=profiles;this.runtime=runtime;this.changed=changed;
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(Math.max(26,table.getRowHeight()));
        table.getColumnModel().getColumn(0).setPreferredWidth(75);
        table.getColumnModel().getColumn(1).setPreferredWidth(280);
        table.getColumnModel().getColumn(2).setPreferredWidth(520);
        table.putClientProperty("terminateEditOnFocusLost",Boolean.TRUE);
        table.addMouseListener(new java.awt.event.MouseAdapter(){
            @Override public void mouseClicked(java.awt.event.MouseEvent event){
                if(event.getClickCount()==2&&table.getSelectedColumn()!=0)edit(parent);
            }
        });
        model.addTableModelListener(event->{
            if(loading||event.getColumn()!=0||event.getFirstRow()<0||event.getFirstRow()>=tokens.size())return;
            int row=event.getFirstRow();boolean enabled=Boolean.TRUE.equals(model.getValueAt(row,0));
            mutate(copy->{WorkflowTokenRules.Token old=copy.get(row);copy.set(row,old.withEnabled(enabled));});
        });
        activity.setToolTipText("BurpのSessions tracerにも実行履歴がなければ、Session handling ruleのScopeとActionを確認してください");
        JPanel state=new JPanel();state.setLayout(new BoxLayout(state,BoxLayout.Y_AXIS));state.add(activity);state.add(macroActivity);
        root.add(state,BorderLayout.NORTH);root.add(new JScrollPane(table),BorderLayout.CENTER);
        JPanel buttons=new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton add=new JButton("Add"),edit=new JButton("Edit"),remove=new JButton("Remove");
        JButton duplicate=new JButton("Duplicate"),reset=new JButton("Reset");
        JButton up=new JButton("Up"),down=new JButton("Down");
        add.addActionListener(e->open(parent,null));edit.addActionListener(e->edit(parent));
        remove.addActionListener(e->{int row=row();if(row>=0)mutate(copy->copy.remove(row));});
        duplicate.addActionListener(e->duplicate());
        reset.addActionListener(e->{int row=row();if(row>=0)runtime.reset(tokens.get(row).id());});
        up.addActionListener(e->move(-1));down.addActionListener(e->move(1));
        for(JButton button:new JButton[]{add,edit,remove,duplicate,reset,up,down})buttons.add(button);
        root.add(buttons,BorderLayout.SOUTH);
        runtime.setListener(values->SwingUtilities.invokeLater(()->{current=values;refresh();}));
        runtime.setActivityListener(value->SwingUtilities.invokeLater(()->activity.setText(value.display())));
        runtime.setMacroStatusListener(value->SwingUtilities.invokeLater(()->macroActivity.setText(value)));
    }

    Component component(){return root;}
    String activityText(){return activity.getText();}
    List<WorkflowTokenRules.Token> tokens(){return List.copyOf(tokens);}
    void setHistorySource(WorkflowHistorySource value){history=value==null?List::of:value;}

    void load(List<WorkflowTokenRules.Token> value){
        tokens=new ArrayList<>(value);current=runtime.current();refresh();
    }

    private void open(Component parent,WorkflowTokenRules.Token existing){
        int serial=tokens.size()+1;
        WorkflowTokenTabbedEditor.open(parent,crypto,profiles,history,existing,serial,token->{
            mutate(copy->{
                if(existing==null)copy.add(token);
                else{
                    int index=-1;for(int i=0;i<copy.size();i++)if(copy.get(i).id().equals(existing.id())){index=i;break;}
                    if(index<0)throw new IllegalArgumentException("編集対象が見つかりません");
                    copy.set(index,token);
                }
            });
        });
    }

    private void edit(Component parent){int row=row();if(row>=0)open(parent,tokens.get(row));}
    private int row(){int row=table.getSelectedRow();return row<0?-1:table.convertRowIndexToModel(row);}

    private void duplicate(){
        int row=row();if(row<0)return;
        WorkflowTokenRules.Token old=tokens.get(row);int serial=tokens.size()+1;
        WorkflowTokenRules.Token copy=new WorkflowTokenRules.Token(WorkflowTokenRules.newId(),old.name()+" Copy",
            uniqueVariable("token"+serial),old.enabled(),old.decryptRule(),old.encryptRule(),old.take(),old.update());
        mutate(all->all.add(row+1,copy));
        table.setRowSelectionInterval(row+1,row+1);
    }

    private String uniqueVariable(String base){
        String value=base;int n=2;
        while(hasVariable(value))value=base+(n++);
        return value;
    }
    private boolean hasVariable(String value){return tokens.stream().anyMatch(t->t.variable().equals(value));}

    private void move(int direction){
        int row=row(),target=row+direction;if(row<0||target<0||target>=tokens.size())return;
        mutate(copy->{WorkflowTokenRules.Token value=copy.remove(row);copy.add(target,value);});
        table.setRowSelectionInterval(target,target);
    }

    @FunctionalInterface private interface Mutation {void apply(List<WorkflowTokenRules.Token> copy);}
    private void mutate(Mutation mutation){
        List<WorkflowTokenRules.Token> before=tokens;
        List<WorkflowTokenRules.Token> candidate=new ArrayList<>(before);mutation.apply(candidate);
        try{changed.accept(List.copyOf(candidate));tokens=candidate;refresh();}
        catch(RuntimeException failure){tokens=before;refresh();throw failure;}
    }

    private void refresh(){
        int selected=row();loading=true;
        try{
            model.setRowCount(0);
            for(WorkflowTokenRules.Token token:tokens)
                model.addRow(new Object[]{token.enabled(),token.name(),current.getOrDefault(token.id(),"")});
            if(selected>=0&&selected<model.getRowCount())table.setRowSelectionInterval(selected,selected);
        }finally{loading=false;}
    }
}
