/// @file roundedpopup.h
/// @brief 真圆角浮窗:透明背景 + 圆角底/边自绘
/// @details 顶层窗四角不露方角;调用方布局边距须大于圆角半径,
///          内容不被角部裁切。示波器悬浮字段树浮窗用。
#ifndef BPLC_ROUNDEDPOPUP_H
#define BPLC_ROUNDEDPOPUP_H

#include <QPainter>
#include <QPainterPath>
#include <QWidget>

class RoundedPopup : public QWidget {
public:
    explicit RoundedPopup(QWidget* parent)
        : QWidget(parent, Qt::ToolTip | Qt::FramelessWindowHint) {
        setAttribute(Qt::WA_TranslucentBackground);
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);
        const QRectF frame = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
        QPainterPath path;
        path.addRoundedRect(frame, 10, 10);
        p.fillPath(path, palette().window());
        p.setPen(palette().mid().color());
        p.setBrush(Qt::NoBrush);
        p.drawPath(path);
    }
};

#endif  // BPLC_ROUNDEDPOPUP_H
