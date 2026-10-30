package com.example.burpaes;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Small strict UTF-8 JSON tree; no bundled dependencies or floating point coercion. */
public final class MiniJson {
    private MiniJson() {}
    public record NumberLiteral(String value) {}
    public record Leaf(String pointer, String value) {}
    public static Object parse(String s) {
        if (s.length() > 4_000_000) throw new IllegalArgumentException("JSON too large");
        Parser p = new Parser(s); if (s.startsWith("\uFEFF")) p.pos=1;
        Object result = p.value(0); p.ws();
        if (p.pos != s.length()) throw new IllegalArgumentException("Trailing JSON content at " + p.pos);
        return result;
    }
    public static boolean looksLikeContainer(String s) {
        String trimmed = s.stripLeading();
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return false;
        try { parse(s); return true; } catch (RuntimeException e) { return false; }
    }
    public static String stringify(Object value) {
        StringBuilder b = new StringBuilder(); append(b, value, 0); return b.toString();
    }
    @SuppressWarnings("unchecked")
    private static void append(StringBuilder b, Object value, int depth) {
        if (depth > 100) throw new IllegalArgumentException("JSON too deep");
        if (value == null) b.append("null");
        else if (value instanceof String s) quote(b, s);
        else if (value instanceof Boolean bool) b.append(bool);
        else if (value instanceof NumberLiteral num) b.append(num.value());
        else if (value instanceof Map<?, ?> map) {
            b.append('{'); boolean first = true;
            for (var entry : map.entrySet()) {
                if (!first) b.append(','); first = false;
                quote(b, (String) entry.getKey()); b.append(':'); append(b, entry.getValue(), depth + 1);
            }
            b.append('}');
        } else if (value instanceof List<?> list) {
            b.append('['); boolean first = true;
            for (Object item : list) { if (!first) b.append(','); first = false; append(b, item, depth + 1); }
            b.append(']');
        } else throw new IllegalArgumentException("Unsupported JSON value " + value.getClass());
    }
    private static void quote(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\b' -> b.append("\\b");
                case '\f' -> b.append("\\f");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 32) b.append(String.format("\\u%04x", (int)c));
                    else b.append(c);
                }
            }
        }
        b.append('"');
    }
    /** RFC 6901 JSON pointer; "" selects the root. */
    public static Object at(Object root, String ptr) {
        Object current = root;
        for (String segment : segments(ptr)) {
            if (current instanceof Map<?, ?> m) {
                if (!m.containsKey(segment)) throw new IllegalArgumentException("JSON path not found: " + ptr);
                current = m.get(segment);
            } else if (current instanceof List<?> l) current = l.get(index(segment, l.size()));
            else throw new IllegalArgumentException("JSON path not traversable: " + ptr);
        }
        return current;
    }
    @SuppressWarnings("unchecked")
    public static Object set(Object root, String ptr, Object newValue) {
        List<String> parts = segments(ptr);
        if (parts.isEmpty()) return newValue;
        Object parent = root;
        for (int i = 0; i < parts.size() - 1; i++) {
            String seg = parts.get(i);
            if (parent instanceof Map<?, ?> m) {
                if (!m.containsKey(seg)) throw new IllegalArgumentException("JSON path not found: " + ptr);
                parent = m.get(seg);
            } else if (parent instanceof List<?> l) parent = l.get(index(seg, l.size()));
            else throw new IllegalArgumentException("JSON path not traversable: " + ptr);
        }
        String tail = parts.get(parts.size() - 1);
        if (parent instanceof Map<?, ?> m) {
            if (!m.containsKey(tail)) throw new IllegalArgumentException("JSON path not found: " + ptr);
            ((Map<String,Object>)m).put(tail, newValue);
        } else if (parent instanceof List<?> l) ((List<Object>)l).set(index(tail, l.size()), newValue);
        else throw new IllegalArgumentException("JSON path not traversable: " + ptr);
        return root;
    }
    private static List<String> segments(String ptr) {
        if (ptr == null) throw new IllegalArgumentException("JSON pointer is required");
        if (ptr.isEmpty()) return List.of();
        if (!ptr.startsWith("/")) throw new IllegalArgumentException("Use RFC6901 pointer like /data or /data/token");
        String[] a = ptr.substring(1).split("/", -1); List<String> out = new ArrayList<>();
        for (String seg : a) {
            for(int i=0;i<seg.length();i++) if(seg.charAt(i)=='~') {
                if(++i>=seg.length() || (seg.charAt(i)!='0' && seg.charAt(i)!='1'))
                    throw new IllegalArgumentException("JSON Pointerの~エスケープが不正です");
            }
            out.add(seg.replace("~1", "/").replace("~0", "~"));
        }
        return out;
    }
    private static int index(String s, int size) {
        if(!s.matches("0|[1-9][0-9]*")) throw new IllegalArgumentException("配列添字は0または先頭0なしの正整数です");
        int i = Integer.parseInt(s);
        if (i < 0 || i >= size) throw new IllegalArgumentException("Array index out of range");
        return i;
    }
    public static List<Leaf> leaves(Object root) {
        List<Leaf> result = new ArrayList<>(); leavesInto(root, "", result, 0); return result;
    }
    private static void leavesInto(Object node, String pointer, List<Leaf> result, int depth) {
        if (depth > 40) throw new IllegalArgumentException("挿入位置探索の深さ上限40を超えました");
        if (result.size() >= 256) throw new IllegalArgumentException("挿入位置の上限256を超えました。暗号領域を小さく分けてください");
        if (node instanceof Map<?, ?> m) {
            for (var e : m.entrySet()) {
                String name = ((String)e.getKey()).replace("~", "~0").replace("/", "~1");
                leavesInto(e.getValue(), pointer + "/" + name, result, depth+1);
            }
        } else if (node instanceof List<?> l) {
            for (int i = 0; i < l.size(); i++) leavesInto(l.get(i), pointer + "/" + i, result, depth+1);
        } else if (node instanceof String s) result.add(new Leaf(pointer, s));
        else if (node == null || node instanceof NumberLiteral || node instanceof Boolean)
            result.add(new Leaf(pointer, stringify(node)));
    }
    private static final class Parser {
        final String s; int pos;
        Parser(String s) { this.s = s; }
        void ws() { while (pos<s.length() && " \t\n\r".indexOf(s.charAt(pos)) >= 0) pos++; }
        char ch() { if(pos>=s.length()) throw new IllegalArgumentException("Unexpected end of JSON"); return s.charAt(pos); }
        void expect(char c) { ws(); if (ch()!=c) throw new IllegalArgumentException("Expected " + c + " at " + pos); pos++; }
        Object value(int depth) {
            if (depth > 100) throw new IllegalArgumentException("JSON too deeply nested");
            ws(); char c=ch();
            if(c=='"') return string();
            if(c=='{') {
                pos++; LinkedHashMap<String,Object> obj = new LinkedHashMap<>(); ws();
                if(ch()=='}') {pos++; return obj;}
                while(true) {
                    ws(); String k=string(); expect(':'); Object v=value(depth+1);
                    if(obj.containsKey(k)) throw new IllegalArgumentException("Duplicate JSON key (value omitted): " + pos);
                    obj.put(k, v);
                    ws(); char next=ch(); pos++; if(next=='}') break;
                    if(next!=',') throw new IllegalArgumentException("Expected ',' in object");
                }
                return obj;
            }
            if(c=='[') {
                pos++; List<Object> arr=new ArrayList<>(); ws();
                if(ch()==']') {pos++; return arr;}
                while(true) {
                    arr.add(value(depth+1)); ws(); char next=ch(); pos++;
                    if(next==']') break; if(next!=',') throw new IllegalArgumentException("Expected ',' in array");
                }
                return arr;
            }
            if(s.startsWith("true",pos)) {pos+=4; return true;}
            if(s.startsWith("false",pos)) {pos+=5; return false;}
            if(s.startsWith("null",pos)) {pos+=4; return null;}
            int begin=pos;
            if(c=='-') pos++;
            if(ch()=='0') pos++;
            else { if(ch()<'1'||ch()>'9') throw new IllegalArgumentException("Bad JSON number");
                   while(pos<s.length() && (s.charAt(pos)>='0' && s.charAt(pos)<='9')) pos++; }
            if(pos<s.length() && s.charAt(pos)=='.') {
                pos++; if(!(ch()>='0' && ch()<='9')) throw new IllegalArgumentException("Bad fraction");
                while(pos<s.length()&& (s.charAt(pos)>='0' && s.charAt(pos)<='9')) pos++;
            }
            if(pos<s.length() && (s.charAt(pos)=='e'||s.charAt(pos)=='E')) {
                pos++; if(pos<s.length() && (s.charAt(pos)=='+'||s.charAt(pos)=='-')) pos++;
                if(!(ch()>='0' && ch()<='9')) throw new IllegalArgumentException("Bad exponent");
                while(pos<s.length()&& (s.charAt(pos)>='0' && s.charAt(pos)<='9')) pos++;
            }
            return new NumberLiteral(s.substring(begin,pos));
        }
        String string() {
            if(ch()!='"') throw new IllegalArgumentException("Expected string at " + pos);
            pos++; StringBuilder b = new StringBuilder();
            while (true) {
                char c=ch(); pos++;
                if(c=='"') return b.toString();
                if(c=='\\') {
                    char e=ch(); pos++;
                    switch(e) {
                        case '"','\\','/' -> b.append(e);
                        case 'b' -> b.append('\b'); case 'f' -> b.append('\f');
                        case 'n' -> b.append('\n'); case 'r' -> b.append('\r'); case 't' -> b.append('\t');
                        case 'u' -> {
                            if(pos+4>s.length()) throw new IllegalArgumentException("Short unicode escape");
                            int cp;
                            try {cp=Integer.parseInt(s.substring(pos,pos+4),16);} catch(NumberFormatException ex){throw new IllegalArgumentException("Bad unicode escape");}
                            pos+=4; b.append((char)cp);
                        }
                        default -> throw new IllegalArgumentException("Bad string escape");
                    }
                } else {
                    if(c<32) throw new IllegalArgumentException("Control character in JSON string");
                    b.append(c);
                }
            }
        }
    }
}
