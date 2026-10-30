package com.example.burpaes;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import javax.imageio.ImageIO;
import java.nio.file.*;
import java.util.concurrent.atomic.*;
import java.util.function.BooleanSupplier;

public final class UiRegressionTest {
    static int checks=0;
    static BridgeUi ui;
    static AtomicReference<BridgeConfig> actual=new AtomicReference<>();
    static void check(boolean b,String message){checks++;if(!b)throw new AssertionError(message);}
    static void edt(Runnable r)throws Exception{SwingUtilities.invokeAndWait(r);}
    static boolean condition(BooleanSupplier c)throws Exception{AtomicBoolean b=new AtomicBoolean();edt(()->b.set(c.getAsBoolean()));return b.get();}
    static void waitFor(BooleanSupplier p)throws Exception{long deadline=System.nanoTime()+6_000_000_000L;while(!condition(p)){if(System.nanoTime()>deadline)throw new AssertionError("async UI timeout");Thread.sleep(25);}}
    public static void main(String[] args)throws Exception{
        edt(()->{
            ui=new BridgeUi(actual::set);check(ui.pages.getTabCount()==4,"workflow page within the single suite tab");ui.key.setText(AdversarialRegressionTest.KEY);ui.iv.setText(AdversarialRegressionTest.IV);
            WorkflowPanel workflowPanel=new WorkflowPanel(ui.component(),actual::get,java.util.List::of,
                new WorkflowRuntime(),ignored->{});
            Container workflowRoot=(Container)workflowPanel.component();
            Component workflowRail=((BorderLayout)workflowRoot.getLayout()).getLayoutComponent(BorderLayout.WEST);
            check(workflowRail instanceof JPanel,"workflow actions are placed left of the table");
            Component workflowButtons=((BorderLayout)((JPanel)workflowRail).getLayout()).getLayoutComponent(BorderLayout.NORTH);
            check(workflowButtons instanceof JPanel&&((JPanel)workflowButtons).getLayout() instanceof GridLayout
                &&((JPanel)workflowButtons).getComponentCount()==7,"workflow actions form one compact vertical column");
            workflowRoot.setSize(1000,700);workflowRoot.doLayout();((JPanel)workflowRail).doLayout();
            check(workflowButtons.getHeight()<workflowRoot.getHeight()/2,"workflow buttons do not stretch to full height");
            ui.rulesModel.setValueAt(true,0,0);ui.rulesModel.setValueAt("^/api/test$",0,5);
            ui.rulesModel.addRow(new Object[]{false,"","","","","[INVALID","INVALID","","missing","INVALID","","missing"});
            check(ui.isDirty(),"draft status after edit");ui.applyDraft();check(!ui.isDirty()&&actual.get()==ui.activeConfig(),"apply snapshot and UI sync");
            BridgeConfig before=actual.get();ui.key.setText("bad");check(ui.isDirty(),"dirty banner for invalid key edit");
            try{ui.applyDraft();throw new AssertionError("invalid config applied");}catch(IllegalArgumentException expected){checks++;}
            check(actual.get()==before,"invalid apply retains previous active settings");ui.key.setText(AdversarialRegressionTest.KEY);
            ui.algorithm.setSelectedItem(AesCodec.Algorithm.AES_ECB_PKCS5);check(!ui.iv.isEnabled()&&!ui.ivFormat.isEnabled(),"ECB disables IV inputs");check(ui.encoding.getSelectedItem()==AesCodec.Encoding.HEX_IV_DOT_CIPHER,"algorithm doesn't silently rewrite wire format");
            try{ui.validateDraft();throw new AssertionError("ECB+IV not rejected");}catch(IllegalArgumentException expected){checks++;}
            ui.encoding.setSelectedItem(AesCodec.Encoding.HEX);check(ui.validateDraft()!=null,"ECB can use HEX");
            ui.algorithm.setSelectedItem(AesCodec.Algorithm.AES_GCM_NOPADDING);ui.encoding.setSelectedItem(AesCodec.Encoding.HEX_IV_DOT_CIPHER);
            check(!ui.iv.isEnabled()&&ui.validateDraft()!=null,"GCM does not validate stale disabled CBC IV");
            ui.algorithm.setSelectedItem(AesCodec.Algorithm.AES_CBC_PKCS7);ui.charset.setSelectedItem("UTF-8");ui.applyDraft();
            ui.plaintext.setText("日本語のデコーダー😀");ui.convertNow(false);
        });
        waitFor(()->!ui.ciphertext.getText().isEmpty());
        edt(()->{
            check(AdversarialRegressionTest.codec().decrypt(ui.ciphertext.getText()).equals("日本語のデコーダー😀"),"async decoder UTF8 roundtrip");
            ui.plaintext.setText("a".repeat(80_000));ui.convertNow(false);ui.plaintext.setText("latest");
            check(ui.ciphertext.getText().isEmpty(),"old decoder output cleared immediately");ui.convertNow(false);
        });
        waitFor(()->!ui.ciphertext.getText().isEmpty());
        edt(()->{
            check(AdversarialRegressionTest.codec().decrypt(ui.ciphertext.getText()).equals("latest"),"stale worker result cannot overwrite latest");
            ui.ciphertext.setText(AdversarialRegressionTest.codec().encrypt("復号側のテスト"));ui.convertNow(false);
        });
        waitFor(()->ui.plaintext.getText().equals("復号側のテスト"));
        edt(()->{
            check(ui.plaintext.getText().equals("復号側のテスト"),"automatic direction tracks ciphertext input");
            ui.ciphertext.setText("invalid.");ui.convertNow(false);
        });
        waitFor(()->ui.decoderStatus.getText().contains("失敗"));
        edt(()->{check(ui.plaintext.getText().isEmpty(),"failed decode doesn't retain old plaintext");ui.stop();check(actual.get()==null&&ui.activeConfig()==null,"stop callback and UI state agree");});
        if(args.length>0&&!GraphicsEnvironment.isHeadless()){
            Path dest=Paths.get(args[0]);Files.createDirectories(dest);
            edt(()->{
                try{
                    ui.rulesModel.removeRow(1);ui.key.setText(AdversarialRegressionTest.KEY);ui.iv.setText(AdversarialRegressionTest.IV);ui.applyDraft();ui.rulesModel.setValueAt("^/api/login$",0,5);ui.plaintext.setText("{\"GROUP_ID\":\"OS2701\"}");
                    JFrame frame=new JFrame("ReqResDecrypter - UI確認");frame.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);frame.setContentPane((Container)ui.component());frame.setSize(1160,800);frame.setLocation(0,0);frame.setVisible(true);frame.validate();
                    for(int tab:new int[]{0,1,2,3}){ui.pages.setSelectedIndex(tab);frame.validate();BufferedImage image=new BufferedImage(frame.getWidth(),frame.getHeight(),BufferedImage.TYPE_INT_RGB);Graphics2D g=image.createGraphics();frame.paint(g);g.dispose();ImageIO.write(image,"png",dest.resolve("ui-tab-"+tab+".png").toFile());}
                    check(ui.key.getWidth()>250,"key input usable width");check(ui.pages.getWidth()>950,"content area responsive");frame.dispose();
                }catch(Exception ex){throw new RuntimeException(ex);}
            });
        }
        edt(()->ui.close());System.out.println("PASS: "+checks+" UI assertions (EDT, drafts, validation, async decoder, rendered screenshots)");
    }
}
