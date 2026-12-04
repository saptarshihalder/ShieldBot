package org.shieldbot.mobile;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.View;

final class DotBar extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean[] layers = new boolean[0];
    private final float density;

    DotBar(Context context) {
        super(context);
        density = context.getResources().getDisplayMetrics().density;
    }

    void set(boolean[] states) {
        layers = states.clone();
        invalidate();
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        setMeasuredDimension(MeasureSpec.getSize(widthSpec), Math.round(18 * density));
    }

    @Override protected void onDraw(Canvas canvas) {
        int cells = layers.length * 4;
        if (cells == 0) return;
        float gap = 4 * density;
        float size = Math.min(14 * density, (getWidth() - gap * (cells - 1)) / cells);
        float y = (getHeight() - size) / 2;
        for (int i = 0; i < cells; i++) {
            boolean on = layers[i / 4];
            paint.setColor(on ? 0xFFFFFFFF : 0xFF262626);
            float x = i * (size + gap);
            canvas.drawRoundRect(x, y, x + size, y + size, size * 0.3f, size * 0.3f, paint);
        }
    }
}
