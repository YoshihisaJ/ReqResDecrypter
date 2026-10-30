package com.example.burpaes;

import java.awt.Color;
import java.awt.Component;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;
import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableColumnModel;

/** Proxy History-style metadata and native Burp highlight colours for either History window. */
final class WorkflowHistoryTable {
    private static final String[] COLUMNS={"#","時刻","Host","Method","URL","Status","Length","MIME","Notes"};
    private static final int[] WIDTHS={54,132,195,76,375,72,76,94,225};

    private WorkflowHistoryTable(){}

    static DefaultTableModel model(){
        return new DefaultTableModel(COLUMNS,0){
            @Override public boolean isCellEditable(int row,int column){return false;}
            @Override public Class<?> getColumnClass(int column){
                return column==0||column==5||column==6?Integer.class:String.class;
            }
        };
    }

    static void add(DefaultTableModel model,WorkflowHistorySource.Item item){
        model.addRow(new Object[]{item.id(),item.time(),item.host(),item.method(),item.path(),
            item.status()<0?null:item.status(),
            item.responseLength()<0?null:item.responseLength(),item.mimeType(),
            item.notes().replace('\r',' ').replace('\n',' ')});
    }

    static void configure(JTable table,Supplier<List<WorkflowHistorySource.Item>> rows){
        table.setRowHeight(Math.max(26,table.getRowHeight()));
        table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        TableColumnModel columns=table.getColumnModel();
        for(int i=0;i<WIDTHS.length;i++)columns.getColumn(i).setPreferredWidth(WIDTHS[i]);
        columns.getColumn(0).setMinWidth(45);
        table.setDefaultRenderer(Object.class,new HighlightRenderer(rows));
        table.setDefaultRenderer(String.class,new HighlightRenderer(rows));
        table.setDefaultRenderer(Integer.class,new HighlightRenderer(rows));
    }

    static Color color(String burpColor){
        if(burpColor==null)return null;
        return switch(burpColor.toUpperCase(Locale.ROOT)){
            case "RED"->new Color(238,100,107);
            case "ORANGE"->new Color(249,169,86);
            case "YELLOW"->new Color(246,223,98);
            case "GREEN"->new Color(129,205,123);
            case "CYAN"->new Color(102,206,210);
            case "BLUE"->new Color(115,164,239);
            case "PINK"->new Color(245,163,202);
            case "MAGENTA"->new Color(201,137,222);
            case "GRAY"->new Color(168,168,168);
            default->null;
        };
    }

    private static Color blend(Color base,Color accent){
        // Preserve contrast with Burp's active light or dark theme.
        return new Color((base.getRed()*64+accent.getRed()*36)/100,
            (base.getGreen()*64+accent.getGreen()*36)/100,
            (base.getBlue()*64+accent.getBlue()*36)/100);
    }

    @SuppressWarnings("serial")
    private static final class HighlightRenderer extends DefaultTableCellRenderer {
        private static final long serialVersionUID=1L;
        private final Supplier<List<WorkflowHistorySource.Item>> rows;
        HighlightRenderer(Supplier<List<WorkflowHistorySource.Item>> rows){this.rows=rows;}

        @Override public Component getTableCellRendererComponent(JTable table,Object value,
                                                                   boolean selected,boolean focus,
                                                                   int viewRow,int viewColumn){
            super.getTableCellRendererComponent(table,value,selected,focus,viewRow,viewColumn);
            int index=table.convertRowIndexToModel(viewRow);
            List<WorkflowHistorySource.Item> current=rows.get();
            if(index<0||index>=current.size()){
                setToolTipText(null);return this;
            }
            WorkflowHistorySource.Item item=current.get(index);
            Color marked=color(item.highlightColor());
            // The # cell stays coloured even when the entire row is selected.
            if(marked!=null){
                if(table.convertColumnIndexToModel(viewColumn)==0){
                    setBackground(marked);
                    setForeground(Color.BLACK);
                }else if(!selected){
                    setBackground(blend(table.getBackground(),marked));
                    setForeground(table.getForeground());
                }
            }
            setToolTipText(item.notes().isBlank()?null:item.notes());
            return this;
        }
    }
}
