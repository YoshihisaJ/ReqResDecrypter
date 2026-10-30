package com.example.burpaes;

import java.nio.charset.StandardCharsets;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * A clean Intruder template: Burp displays only readable JSON and its ordinary
 * insertion ranges. No URL encoding or AESBRIDGE payload markers are exposed.
 *
 * During sending, unchanged fixed JSON fragments are checked and arbitrary
 * payload bytes are extracted from the intervening positions. Each payload is
 * JSON-escaped before rebuilding a valid JSON document, so raw quotes, newlines
 * and injection syntax cannot break the transport envelope.
 */
public final class PlainIntruderTemplate {
    public record Position(String pointer, int startByte, int endByte, char kind) {}
    private record Marker(String pointer, String prefix, String suffix, String base, char kind, int at) {}
    private final String visibleJson;
    private final List<String> boundaries;
    private final List<Position> positions;
    private final List<String> originalFragments;

    private PlainIntruderTemplate(String visibleJson, List<String> boundaries, List<Position> positions) {
        this.visibleJson=visibleJson;
        this.boundaries=List.copyOf(boundaries);
        this.positions=List.copyOf(positions);
        byte[] bytes=visibleJson.getBytes(StandardCharsets.UTF_8);
        originalFragments=positions.stream().map(p -> new String(bytes,p.startByte(),p.endByte()-p.startByte(),StandardCharsets.UTF_8)).toList();
    }
    public String visibleJson() { return visibleJson; }
    public List<Position> positions() { return positions; }

    public record EncodedParameter(String value, List<Position> positions) {}

    /** Keep a query/form parameter at its original HTTP location, rather than moving JSON to the body.
     *  All slots are byte offsets in the ASCII percent-encoded parameter value. */
    public EncodedParameter encodedForParameter() {
        StringBuilder value = new StringBuilder();
        List<Position> encodedPositions = new ArrayList<>();
        for (int i = 0; i < positions.size(); i++) {
            value.append(encodePart(boundaries.get(i)));
            int start = value.length();
            value.append(encodePart(originalFragments.get(i)));
            int end = value.length();
            Position old = positions.get(i);
            encodedPositions.add(new Position(old.pointer(), start, end, old.kind()));
        }
        value.append(encodePart(boundaries.get(boundaries.size() - 1)));
        return new EncodedParameter(value.toString(), List.copyOf(encodedPositions));
    }


    /** Absolute byte offset of the URI in Burp's serialized HTTP request line. */
    public static int findPathOffset(byte[] request, String expectedPath) {
        int first=-1,second=-1,limit=Math.min(request.length,16384);
        for(int i=0;i<limit;i++){
            if(request[i]=='\r'||request[i]=='\n')break;
            if(request[i]==' '){if(first<0)first=i;else{second=i;break;}}
        }
        byte[] path=expectedPath.getBytes(StandardCharsets.UTF_8);
        if(first<=0||second<first+1||second-first-1!=path.length)
            throw new IllegalArgumentException("CB-OFFSET: Intruderのリクエスト行を確認できません");
        for(int i=0;i<path.length;i++)if(request[first+1+i]!=path[i])
            throw new IllegalArgumentException("CB-OFFSET: IntruderのURLが変換されています");
        return first+1;
    }

    private static String encodePart(String part) {
        // Always use %20, never '+'. A raw '+' in an Intruder payload is
        // rejected rather than silently changing into a space.
        return URLEncoder.encode(part, StandardCharsets.UTF_8).replace("+", "%20");
    }


    public static PlainIntruderTemplate prepare(String json, String pointerFilter) {
        if (!MiniJson.looksLikeContainer(json))
            throw new IllegalArgumentException("Intruder用の平文はJSONオブジェクトまたは配列である必要があります");
        PayloadMarkers.Prepared marked=PayloadMarkers.prepare(json,pointerFilter);
        List<Marker> ordered = new ArrayList<>();
        for(PayloadMarkers.Slot slot:marked.slots()) {
            int at=marked.text().indexOf(slot.prefix());
            if (at<0) throw new IllegalStateException("内部の挿入位置が見つかりません");
            String p=slot.prefix();
            // __AESBRIDGE_<id>_<kind>_<index>_BEGIN__
            char kind=p.charAt("__AESBRIDGE_".length()+24+1);
            ordered.add(new Marker(slot.pointer(),p,slot.suffix(),slot.baseValue(),kind,at));
        }
        ordered.sort(Comparator.comparingInt(Marker::at));
        String tagged=marked.text();
        StringBuilder rendered=new StringBuilder();
        List<String> pieces=new ArrayList<>();
        List<Position> ranges=new ArrayList<>();
        int cursor=0;
        for (Marker m:ordered) {
            int start=tagged.indexOf(m.prefix(),cursor);
            int after=tagged.indexOf(m.suffix(),start+m.prefix().length());
            if (start<0 || after<0) throw new IllegalStateException("内部マーカーが壊れています");
            String fixed=tagged.substring(cursor,start);
            if(m.kind()!='S') {
                if (!fixed.endsWith("\"") || after+m.suffix().length()>=tagged.length()
                    || tagged.charAt(after+m.suffix().length())!='\"')
                    throw new IllegalArgumentException("JSON値のマーカー位置が不正です");
                fixed=fixed.substring(0,fixed.length()-1);
            }
            pieces.add(fixed);
            rendered.append(fixed);
            int from=rendered.toString().getBytes(StandardCharsets.UTF_8).length;
            String base=stringContent(m.kind(),m.base());
            rendered.append(base);
            int to=rendered.toString().getBytes(StandardCharsets.UTF_8).length;
            ranges.add(new Position(m.pointer(),from,to,m.kind()));
            cursor=after+m.suffix().length()+(m.kind()=='S' ? 0 : 1);
        }
        String tail=tagged.substring(cursor);
        pieces.add(tail);
        rendered.append(tail);
        String clean=rendered.toString();
        MiniJson.parse(clean); // valid original JSON must remain valid
        return new PlainIntruderTemplate(clean,pieces,ranges);
    }

    /**
     * Scanner payloads are deliberately allowed to contain invalid percent escapes.
     * Decode valid escaped UTF-8, preserve malformed escapes literally, and never
     * treat a raw '+' as a space. This is ONLY used inside an identified STAGE field.
     */
    public static String decodeScannerEncoded(String input) {
        StringBuilder output=new StringBuilder(input.length());
        for(int i=0;i<input.length();) {
            int begin=i;
            byte[] escaped=new byte[(input.length()-i)/3];
            int count=0;
            while(i+2<input.length()&&input.charAt(i)=='%') {
                int high=Character.digit(input.charAt(i+1),16);
                int low=Character.digit(input.charAt(i+2),16);
                if(high<0||low<0)break;
                escaped[count++]=(byte)((high<<4)|low);
                i+=3;
            }
            if(count==0){output.append(input.charAt(i++));continue;}
            for(int j=0;j<count;) {
                int head=escaped[j]&0xff;
                int bytes=head<0x80?1:head>=0xc2&&head<=0xdf?2:
                    head>=0xe0&&head<=0xef?3:head>=0xf0&&head<=0xf4?4:0;
                if(bytes>0&&j+bytes<=count) {
                    boolean valid=true;
                    for(int k=1;k<bytes;k++)if((escaped[j+k]&0xc0)!=0x80)valid=false;
                    if(bytes==3){int second=escaped[j+1]&0xff;
                        if(head==0xe0&&second<0xa0||head==0xed&&second>=0xa0)valid=false;}
                    if(bytes==4){int second=escaped[j+1]&0xff;
                        if(head==0xf0&&second<0x90||head==0xf4&&second>=0x90)valid=false;}
                    if(valid){output.append(new String(escaped,j,bytes,StandardCharsets.UTF_8));j+=bytes;continue;}
                }
                // An invalid UTF-8 octet remains a literal percent escape.
                output.append(input,begin+j*3,begin+j*3+3);
                j++;
            }
        }
        return output.toString();
    }

    /** Scanner changes at most one encoded JSON-value slot per audit probe.
     * Compare only the encoded field, never the entire request/query: Scanner
     * may also mutate unrelated parameters, headers or the request path.
     * A malformed/ambiguous field is rejected rather than sent as plaintext.
     */
    public String reassembleScannerEncodedValue(String observed) {
        EncodedParameter expected=encodedForParameter();
        if(observed.equals(expected.value())) return visibleJson;
        String reconstructed=null;
        for(int i=0;i<expected.positions().size();i++) {
            Position slot=expected.positions().get(i);
            String prefix=expected.value().substring(0,slot.startByte());
            String suffix=expected.value().substring(slot.endByte());
            if(!observed.startsWith(prefix)||!observed.endsWith(suffix)
                ||observed.length()<prefix.length()+suffix.length())continue;
            String raw=observed.substring(prefix.length(),observed.length()-suffix.length());
            // Literal '+' is payload data, never an implicit form-space.
            String decoded=decodeScannerEncoded(raw);
            String candidate=reassembleScannerSlot(i,decoded);
            if(reconstructed!=null&&!reconstructed.equals(candidate))
                throw new IllegalArgumentException("CB-INTRUDER: Scannerの変更箇所が曖昧です");
            reconstructed=candidate;
        }
        if(reconstructed==null)
            throw new IllegalArgumentException("CB-INTRUDER: 暗号化領域の境界が変更されています");
        return reconstructed;
    }

    /** Rebuild a valid JSON document from arbitrary Intruder payload strings. */
    public String reassemble(String inboundBody) {
        if(positions.isEmpty()) throw new IllegalArgumentException("挿入位置がありません");
        int offset=0;
        if(!inboundBody.startsWith(boundaries.get(0)))
            throw new IllegalArgumentException("Intruderリクエストの固定部分が変更されています（送信を停止）");
        offset+=boundaries.get(0).length();
        StringBuilder output=new StringBuilder(boundaries.get(0));
        for (int i=0;i<positions.size();i++) {
            String next=boundaries.get(i+1);
            int end;
            if(next.isEmpty()) {
                if(i!=positions.size()-1) throw new IllegalStateException("曖昧な挿入位置です");
                end=inboundBody.length();
            } else if (i==positions.size()-1) {
                // The last boundary must be the exact suffix.
                end=inboundBody.endsWith(next) ? inboundBody.length()-next.length() : -1;
            } else {
                end=inboundBody.indexOf(next,offset);
                if (end>=0 && inboundBody.indexOf(next,end+1)>=0)
                    throw new IllegalArgumentException("曖昧なペイロード境界です（送信を停止）");
            }
            if(end<offset) throw new IllegalArgumentException("Intruder挿入位置を特定できません（送信を停止）");
            String raw=inboundBody.substring(offset,end);
            output.append(raw.equals(originalFragments.get(i)) ? raw : stringContent(positions.get(i).kind(),raw)).append(next);
            offset=end+next.length();
        }
        if(offset!=inboundBody.length()) throw new IllegalArgumentException("Intruder本文の余分なデータを検出しました");
        String result=output.toString();
        MiniJson.parse(result);
        return result;
    }

    /** Reconstruct exactly one changed Scanner slot. Unlike reassemble(), the
     * inserted value may contain JSON delimiters that equal a fixed suffix. */
    public String reassembleScannerSlot(int index, String payload) {
        if(index<0 || index>=positions.size())throw new IllegalArgumentException("Scannerの挿入位置がありません");
        StringBuilder output=new StringBuilder(boundaries.get(0));
        for(int i=0;i<positions.size();i++){
            String raw=i==index ? payload : originalFragments.get(i);
            output.append(i!=index || raw.equals(originalFragments.get(i))
                ? raw : stringContent(positions.get(i).kind(),raw));
            output.append(boundaries.get(i+1));
        }
        String result=output.toString();
        MiniJson.parse(result);
        return result;
    }

    private static String stringContent(char kind,String payload) {
        if(kind=='S') {
            String encoded=MiniJson.stringify(payload);
            return encoded.substring(1,encoded.length()-1);
        }
        if(kind=='N' && payload.matches("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")) return payload;
        if(kind=='B' && (payload.equals("true")||payload.equals("false"))) return payload;
        if(kind=='Z' && payload.equals("null")) return payload;
        return MiniJson.stringify(payload);
    }
}
