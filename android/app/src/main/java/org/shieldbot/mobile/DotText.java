package org.shieldbot.mobile;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.util.SparseArray;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

final class DotText extends View {
    private static final String[] FONT = {
        "A0E11111F111111", "B1E11111E11111E", "C0E11101010110E", "D1E11111111111E", "E1F10101E10101F",
        "F1F10101E101010", "G0E11101711110F", "H1111111F111111", "I0E04040404040E", "J0702020202120C",
        "K11121418141211", "L1010101010101F", "M111B1515111111", "N11111915131111", "O0E11111111110E",
        "P1E11111E101010", "Q0E11111115120D", "R1E11111E141211", "S0F10100E01011E", "T1F040404040404",
        "U1111111111110E", "V11111111110A04", "W1111111515150A", "X11110A040A1111", "Y1111110A040404",
        "Z1F01020408101F", "00E11131519110E", "1040C040404040E", "20E11010204081F", "31F02040201110E",
        "402060A121F0202", "51F101E0101110E", "60608101E11110E", "71F010204080808", "80E11110E11110E",
        "90E11110F01020C", ".00000000000C0C", ",000000000C0408", "!04040404040004", "?0E110102040004",
        "-0000001F000000", "/00010204081000", ":000C0C000C0C00", "'0C040800000000", "%18190204081303",
        "+0004041F040400"
    };
    private static final SparseArray<int[]> GLYPHS = new SparseArray<>();

    static {
        for (String entry : FONT) {
            int[] rows = new int[7];
            for (int r = 0; r < 7; r++) rows[r] = Integer.parseInt(entry.substring(1 + r * 2, 3 + r * 2), 16);
            GLYPHS.put(entry.charAt(0), rows);
        }
    }

    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final List<String> lines = new ArrayList<>();
    private final List<Integer> colors = new ArrayList<>();
    private float maxPitch;
    private float progress = 1f;
    private ValueAnimator animator;

    DotText(Context context, float maxPitchDp) {
        super(context);
        maxPitch = maxPitchDp * context.getResources().getDisplayMetrics().density;
    }

    void set(String[] text, int[] color) {
        boolean same = text.length == lines.size();
        for (int i = 0; same && i < text.length; i++) same = text[i].equals(lines.get(i)) && color[i] == colors.get(i);
        if (same) return;
        lines.clear();
        colors.clear();
        for (int i = 0; i < text.length; i++) {
            lines.add(text[i].toUpperCase(Locale.ROOT));
            colors.add(color[i]);
        }
        if (animator != null) animator.cancel();
        animator = ValueAnimator.ofFloat(0f, 1f).setDuration(520);
        animator.setInterpolator(new DecelerateInterpolator());
        animator.addUpdateListener(animation -> {
            progress = (float) animation.getAnimatedValue();
            invalidate();
        });
        requestLayout();
        if (isAttachedToWindow()) animator.start();
        else progress = 1f;
    }

    private static int[] glyph(char c) {
        int[] rows = GLYPHS.get(c);
        return rows != null ? rows : GLYPHS.get('?');
    }

    private static int columns(String line) {
        int total = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            total += c == ' ' ? 3 : width(glyph(c)) + 1;
        }
        return Math.max(1, total - 1);
    }

    private static int width(int[] rows) {
        int bits = 0;
        for (int row : rows) bits |= row;
        if (bits == 0) return 3;
        int left = 4;
        int right = 0;
        for (int col = 0; col < 5; col++) {
            if ((bits & (0x10 >> col)) != 0) {
                left = Math.min(left, col);
                right = Math.max(right, col);
            }
        }
        return right - left + 1;
    }

    private static int offset(int[] rows) {
        int bits = 0;
        for (int row : rows) bits |= row;
        for (int col = 0; col < 5; col++) if ((bits & (0x10 >> col)) != 0) return col;
        return 0;
    }

    private float pitch(int available) {
        int widest = 1;
        for (String line : lines) widest = Math.max(widest, columns(line));
        return Math.min(maxPitch, available / (float) widest);
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        int width = MeasureSpec.getSize(widthSpec);
        float pitch = pitch(width);
        int height = Math.round(lines.size() * 9 * pitch);
        setMeasuredDimension(width, Math.max(height, 1));
    }

    @Override protected void onDraw(Canvas canvas) {
        float pitch = pitch(getWidth());
        float radius = pitch * 0.4f;
        int total = 0;
        for (String line : lines) total = Math.max(total, columns(line));
        float limit = total * progress;
        for (int l = 0; l < lines.size(); l++) {
            String line = lines.get(l);
            paint.setColor(colors.get(l));
            float y0 = l * 9 * pitch + pitch / 2;
            int column = 0;
            for (int i = 0; i < line.length(); i++) {
                char c = line.charAt(i);
                if (c == ' ') {
                    column += 3;
                    continue;
                }
                int[] rows = glyph(c);
                int w = width(rows);
                int shift = offset(rows);
                for (int r = 0; r < 7; r++) {
                    for (int x = 0; x < w; x++) {
                        if ((rows[r] & (0x10 >> (x + shift))) == 0 || column + x > limit) continue;
                        canvas.drawCircle((column + x) * pitch + pitch / 2, y0 + r * pitch, radius, paint);
                    }
                }
                column += w + 1;
            }
        }
    }
}
