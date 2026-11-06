package com.example.burpaes;

import javax.swing.*;
import java.awt.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

/** Tests real Up/Down actions, draft activation and persisted row order on EDT. */
public final class RuleOrderingUiRegressionTest {
    private static int checks;
    private static void ok(boolean yes,String label){checks++;if(!yes)throw new AssertionError(label);}
    private static JButton findButton(Component c,String text){
        if(c instanceof JButton button && text.equals(button.getText()))return button;
        if(c instanceof Container parent){
            for(Component child:parent.getComponents()){
                JButton result=findButton(child,text);
                if(result!=null)return result;
            }
        }
        return null;
    }
    private static JTable findTable(Component c){
        if(c instanceof JTable table)return table;
        if(c instanceof Container parent){
            for(Component child:parent.getComponents()){
                JTable result=findTable(child);
                if(result!=null)return result;
            }
        }
        return null;
    }
    private static Object[] rule(String path,boolean enabled){
        return new Object[]{enabled,"test.sample.com","https","443","GET",path,
            "QUERY_PARAM","REQ_PARAM","default","RAW_BODY","","default"};
    }
    private static BridgeHttp.Request request(String path){
        return new BridgeHttp.Request("test.sample.com",443,true,"GET",path+"?REQ_PARAM=x",
            java.util.List.of(),new byte[0]);
    }
    private static String path(BridgeUi ui,int row){return (String)ui.rulesModel.getValueAt(row,5);}
    private static void run(){
        AtomicReference<String> saved=new AtomicReference<>();
        AtomicReference<BridgeConfig> active=new AtomicReference<>();
        BridgeUi ui=new BridgeUi(active::set);
        ui.setProjectSaver(saved::set);
        try{
            JButton up=findButton(ui.component(),"↑"),down=findButton(ui.component(),"↓");
            ok(up!=null&&down!=null,"Up and Down buttons available");
            ui.key.setText(AdversarialRegressionTest.KEY);
            ui.iv.setText(AdversarialRegressionTest.IV);
            ui.rulesModel.removeRow(0);
            ui.rulesModel.addRow(rule("^/test/.*",true));
            ui.rulesModel.addRow(rule("^/test/submit$",true));
            ui.rulesModel.addRow(rule("^/test/getResult$",true));
            ui.rulesModel.addRow(rule("^/test/unused$",false));
            ui.applyDraft();
            ok(active.get().matching(request("/test/submit")).pathExpression.equals("^/test/.*"),"initial general rule wins");
            String initialSaved=saved.get();
            ui.rulesTable.setRowSelectionInterval(1,1);
            up.doClick();
            ok(path(ui,0).equals("^/test/submit$"),"selected row moved up");
            ok(path(ui,1).equals("^/test/.*"),"neighbour moved down");
            ok(ui.rulesTable.getSelectedRow()==0,"selection follows moved row");
            ok(ui.isDirty(),"moving rule marks pending changes");
            ok(saved.get().equals(initialSaved),"unapplied movement not persisted");
            ok(active.get().matching(request("/test/submit")).pathExpression.equals("^/test/.*"),"active engine unchanged until Apply");
            up.doClick();
            ok(path(ui,0).equals("^/test/submit$"),"top boundary ignored");
            ui.rulesTable.setRowSelectionInterval(2,2);
            up.doClick();
            up.doClick();
            ok(path(ui,0).equals("^/test/getResult$"),"move item across two rows");
            ok(path(ui,1).equals("^/test/submit$"),"independent exact rule retains position");
            ok(path(ui,2).equals("^/test/.*"),"catch-all last among active rows");
            ui.rulesTable.setRowSelectionInterval(3,3);
            down.doClick();
            ok(path(ui,3).equals("^/test/unused$"),"bottom boundary ignored");
            ui.applyDraft();
            ok(active.get().matching(request("/test/submit")).pathExpression.equals("^/test/submit$"),"updated engine selects submit");
            ok(active.get().matching(request("/test/getResult")).pathExpression.equals("^/test/getResult$"),"updated engine selects result");
            ok(active.get().matching(request("/test/any")).pathExpression.equals("^/test/.*"),"updated engine selects catch-all");
            ok(active.get().rules().size()==3,"disabled row omitted from active matching");
            String appliedSaved=saved.get();
            ok(!appliedSaved.equals(initialSaved),"order persisted on Apply");
            AtomicReference<BridgeConfig> reopenedActive=new AtomicReference<>();
            BridgeUi reopened=new BridgeUi(reopenedActive::set);
            try{
                reopened.restoreProjectSettings(appliedSaved);
                ok(reopened.rulesModel.getRowCount()==4,"all rows restored including disabled");
                ok(path(reopened,0).equals("^/test/getResult$"),"result kept first after reopen");
                ok(path(reopened,1).equals("^/test/submit$"),"submit kept second after reopen");
                ok(path(reopened,2).equals("^/test/.*"),"catch-all kept after exact paths");
                ok(!Boolean.TRUE.equals(reopened.rulesModel.getValueAt(3,0)),"disabled last row restored");
                ok(reopenedActive.get().matching(request("/test/submit")).pathExpression.equals("^/test/submit$"),"restored active engine order matches UI");
            }finally{reopened.close();}
            // Reapplying invalidates open sessions, so a workflow-only edit must not do it.
            WorkflowTokenRules.Scope take=new WorkflowTokenRules.Scope("https","test.sample.com","443","/test/submit",
                "token=([a-z]+)","RESPONSE_BODY_REGEX","","",1,"");
            WorkflowTokenRules.Scope update=new WorkflowTokenRules.Scope("https","test.sample.com","443","/test/getResult",
                "token=([a-z]+)","","BODY_REGEX","",1,"");
            WorkflowTokenRules.Token token=new WorkflowTokenRules.Token("t","T","t",true,
                WorkflowTokenRules.NONE,WorkflowTokenRules.NONE,java.util.List.of(take),java.util.List.of(update));
            @SuppressWarnings("unchecked") Map<String,Object> state=(Map<String,Object>)MiniJson.parse(appliedSaved);
            state.put("workflow",WorkflowTokenRules.workflowJson(java.util.List.of(token)));
            int[] applied={0};
            BridgeUi edited=new BridgeUi(cfg->applied[0]++);
            try{
                edited.restoreProjectSettings(MiniJson.stringify(state));
                int restored=applied[0];
                JTable tokens=findTable(edited.workflowPanel.component());
                tokens.getModel().setValueAt(false,0,0);
                ok(!edited.workflowPanel.tokens().get(0).enabled(),"workflow edit committed");
                ok(applied[0]==restored,"workflow-only edit keeps the applied config");
                edited.rulesModel.setValueAt("^/test/changed$",0,5);
                tokens.getModel().setValueAt(true,0,0);
                ok(applied[0]==restored+1,"workflow edit still applies a pending rule change");
            }finally{edited.close();}
        }finally{ui.close();}
        System.out.println("PASS: "+checks+" rule reordering/persistence UI assertions");
    }
    public static void main(String[] args)throws Exception{SwingUtilities.invokeAndWait(RuleOrderingUiRegressionTest::run);}
}
