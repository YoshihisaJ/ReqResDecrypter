package com.example.burpaes;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Temporary in-memory sentinels used only to derive clean JSON ranges.
 * Neither sentinel text nor legacy normalization functions are used on the wire.
 */
public final class PayloadMarkers {
    private PayloadMarkers() {}

    private static final SecureRandom RNG = new SecureRandom();
    private static final String FLAG = "__AESBRIDGE_";
    public record Slot(String pointer, String prefix, String suffix, String baseValue) {}
    public record Prepared(String text, List<Slot> slots) {
        public Prepared { slots = List.copyOf(slots); }
    }

    /** Filter is * for all leaves, or comma-separated pointers relative to encrypted JSON root. */
    public static Prepared prepare(String decoded, String filter) {
        String id = freshId();
        boolean asJson = MiniJson.looksLikeContainer(decoded);
        if (!asJson) {
            if (!(filter == null || filter.isBlank() || filter.trim().equals("*") || filter.trim().equals("/")))
                throw new IllegalArgumentException("この平文には指定したJSONパスがありません");
            String prefix = prefix(id, 'S', 0), suffix = suffix(id, 0);
            return new Prepared('"' + prefix + decoded + suffix + '"', List.of(new Slot("",prefix,suffix,decoded)));
        }
        Object root = MiniJson.parse(decoded);
        List<MiniJson.Leaf> candidates = MiniJson.leaves(root);
        Set<String> selectedPaths = parseFilter(filter);
        List<Slot> slots = new ArrayList<>();
        for (MiniJson.Leaf leaf : candidates) {
            if (!selectedPaths.isEmpty() && !selectedPaths.contains(leaf.pointer())) continue;
            Object original = MiniJson.at(root,leaf.pointer());
            char kind = original instanceof String ? 'S'
                    : original instanceof MiniJson.NumberLiteral ? 'N'
                    : original instanceof Boolean ? 'B' : 'Z';
            String base = original instanceof String str ? str : MiniJson.stringify(original);
            int index = slots.size();
            String prefix=prefix(id,kind,index), suffix=suffix(id,index);
            root=MiniJson.set(root,leaf.pointer(),prefix+base+suffix);
            slots.add(new Slot(leaf.pointer(),prefix,suffix,base));
            if (slots.size() == 256) break;
        }
        if (slots.isEmpty()) throw new IllegalArgumentException("IntruderのJSON Pointerに一致する値がありません");
        if (!selectedPaths.isEmpty() && slots.size() != selectedPaths.size())
            throw new IllegalArgumentException("指定したIntruderのJSON Pointerの一部が存在しません");
        // Expose unescaped base values between markers in the Intruder UI. They need
        // not form valid JSON until the outbound handler normalizes them.
        String serialized = MiniJson.stringify(root);
        for (Slot slot: slots) {
            String encodedBase = MiniJson.stringify(slot.baseValue());
            encodedBase = encodedBase.substring(1,encodedBase.length()-1);
            String marked = slot.prefix() + encodedBase + slot.suffix();
            int occurrence = serialized.indexOf(marked);
            if (occurrence < 0) throw new IllegalStateException("Intruderの挿入位置を確定できません");
            serialized = serialized.substring(0,occurrence) + slot.prefix() + slot.baseValue()
                    + slot.suffix() + serialized.substring(occurrence+marked.length());
        }
        return new Prepared(serialized, slots);
    }

    private static Set<String> parseFilter(String filter) {
        if (filter == null || filter.isBlank() || filter.trim().equals("*")) return Set.of();
        Set<String> set = new HashSet<>();
        for (String item : filter.split(",")) {
            String p=item.trim();
            if(!p.startsWith("/")) throw new IllegalArgumentException("IntruderのJSON Pointerは / で始めてください: "+p);
            set.add(p);
        }
        return set;
    }
    private static String prefix(String id,char type,int n) {
        return FLAG+id+'_'+type+'_'+n+"_BEGIN__";
    }
    private static String suffix(String id,int n) { return FLAG+id+'_'+n+"_END__"; }
    private static String freshId() {
        byte[] b=new byte[12]; RNG.nextBytes(b); return java.util.HexFormat.of().formatHex(b);
    }
    public static boolean hasMarkers(String text) { return text!=null && text.contains(FLAG); }
}
