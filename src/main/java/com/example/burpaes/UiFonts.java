package com.example.burpaes;
import java.awt.*;
import java.util.*;
import javax.swing.*;
/** Choose installed Japanese-capable UI fonts, without shipping font files or overriding theme colors. */
final class UiFonts {
    private UiFonts(){}
    private static String family(String... choices){Set<String> installed=new HashSet<>(Arrays.asList(GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames()));for(String c:choices)if(installed.contains(c))return c;return Font.DIALOG;}
    static void apply(Component c){
        String ui=family("Yu Gothic UI","Hiragino Sans","Noto Sans CJK JP","Meiryo",Font.DIALOG);
        apply(c,new Font(ui,Font.PLAIN,13));
    }
    private static void apply(Component c,Font f){
        if(c instanceof JTextArea t && t.isOpaque())c.setFont(new Font(family("Noto Sans Mono CJK JP","MS Gothic",Font.MONOSPACED),Font.PLAIN,13));
        else if(!(c instanceof JPasswordField))c.setFont(f);
        if(c instanceof JTable t)t.getTableHeader().setFont(f);
        if(c instanceof Container root)for(Component child:root.getComponents())apply(child,f);
    }
}
