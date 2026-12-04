package org.shieldbot.mobile;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.os.SystemClock;
import android.view.View;

final class DotScope extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final float density;
    private boolean alert;
    private boolean active = true;

    DotScope(Context context) {
        super(context);
        density = context.getResources().getDisplayMetrics().density;
    }

    void set(boolean active, boolean alert) {
        this.active = active;
        this.alert = alert;
        invalidate();
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        int width = MeasureSpec.getSize(widthSpec);
        setMeasuredDimension(width, Math.min(width, Math.round(220 * density)));
    }

    @Override protected void onDraw(Canvas canvas) {
        float cx = getWidth() / 2f;
        float cy = getHeight() / 2f;
        float radius = Math.min(getWidth(), getHeight()) * 0.44f;
        double sweep = active ? (SystemClock.uptimeMillis() % 2600) / 2600.0 * Math.PI * 2 : -10;
        for (int ring = 1; ring <= 7; ring++) {
            float r = radius * ring / 7;
            int count = Math.max(6, Math.round(r / (5 * density)));
            for (int i = 0; i < count; i++) {
                double angle = i / (double) count * Math.PI * 2;
                double delta = (sweep - angle) % (Math.PI * 2);
                if (delta < 0) delta += Math.PI * 2;
                double glow = active ? Math.max(0, 1 - delta / 1.6) : 0;
                int alpha = glow > 0.02 ? (int) (255 * (0.2 + glow * 0.8)) : 255;
                int base = glow > 0.02 ? (alert ? 0x00FF2D2D : 0x00FFFFFF) : 0x001E1E1E;
                paint.setColor((alpha << 24) | base);
                canvas.drawCircle(cx + (float) Math.cos(angle) * r, cy + (float) Math.sin(angle) * r,
                    (ring == 7 ? 1.6f : 1.3f) * density, paint);
            }
        }
        paint.setColor(alert ? 0xFFFF2D2D : 0xFFFFFFFF);
        canvas.drawCircle(cx, cy, 4 * density, paint);
        if (active && isShown()) postInvalidateDelayed(33);
    }
}
