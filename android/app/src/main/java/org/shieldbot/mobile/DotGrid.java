package org.shieldbot.mobile;

import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;

final class DotGrid extends Drawable {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final float spacing;
    private final float radius;

    DotGrid(float density) {
        spacing = 18 * density;
        radius = 0.9f * density;
        paint.setColor(0xFF161616);
    }

    @Override public void draw(Canvas canvas) {
        Rect bounds = getBounds();
        canvas.drawColor(0xFF000000);
        for (float y = bounds.top + spacing / 2; y < bounds.bottom; y += spacing) {
            for (float x = bounds.left + spacing / 2; x < bounds.right; x += spacing) canvas.drawCircle(x, y, radius, paint);
        }
    }

    @Override public void setAlpha(int alpha) {
        paint.setAlpha(alpha);
    }

    @Override public void setColorFilter(ColorFilter filter) {
        paint.setColorFilter(filter);
    }

    @Override public int getOpacity() {
        return PixelFormat.OPAQUE;
    }
}
