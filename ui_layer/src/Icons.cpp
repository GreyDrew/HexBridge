#include "Icons.h"

#include <QApplication>
#include <QHash>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QPixmap>

#include <cstdlib>

namespace {

struct Def {
    const char *name;
    const char *path;
};

// Path syntax: absolute M L H V C Z plus R x y w h r (rounded rectangle) and
// E cx cy rx ry (ellipse), on a 24 x 24 grid.
const Def kIcons[] = {
    {"open", "M3 6 H9 L11 8 H21 V19 H3 Z"},
    {"save", "R 4 4 16 16 2 M7 4 V9 H15 V4 M7 20 V14 H17 V20"},
    {"save-copy", "R 8 8 12 12 2 M16 8 V5 H5 V16 H8"},
    {"close", "M6 6 L18 18 M18 6 L6 18"},
    {"undo", "M9 14 L4 9 L9 4 M4 9 H15 C18.3 9 20 11 20 14 C20 17 18.3 19 15 19 H11"},
    {"redo", "M15 14 L20 9 L15 4 M20 9 H9 C5.7 9 4 11 4 14 C4 17 5.7 19 9 19 H13"},
    {"find", "E 11 11 7 7 M16.2 16.2 L21 21"},
    {"replace", "M4 8 H17 M13 4 L17 8 L13 12 M20 16 H7 M11 12 L7 16 L11 20"},
    {"goto", "E 12 12 8 8 M12 2 V6 M12 18 V22 M2 12 H6 M18 12 H22 E 12 12 1.5 1.5"},
    {"insert", "R 4 4 16 16 2 M12 8 V16 M8 12 H16"},
    {"insert-mode", "M9 4 H15 M12 4 V20 M9 20 H15"},
    {"delete", "M4 7 H20 M9 7 V4 H15 V7 M6 7 L7 20 H17 L18 7 M10 11 V16 M14 11 V16"},
    {"fill", "R 4 4 16 16 2 M4 12 L12 4 M4 18 L18 4 M10 20 L20 10"},
    {"copy", "R 9 9 11 11 2 M5 15 H4 V4 H15 V5"},
    {"paste", "R 5 5 14 16 2 M9 5 V3 H15 V5 M9 11 H15 M9 15 H15"},
    {"bookmark", "M6 3 H18 V21 L12 16 L6 21 Z"},
    {"hash", "M9 4 L7 20 M17 4 L15 20 M4 9 H20 M3 15 H19"},
    {"entropy", "M4 4 V20 H20 M7 16 L11 11 L14 14 L19 7"},
    {"strings", "M4 7 H20 M4 12 H16 M4 17 H11"},
    {"carve", "R 3 9 18 11 2 M3 9 L6 4 H18 L21 9 M12 12 V17 M9.5 14.5 L12 17 L14.5 14.5"},
    {"compare", "R 3 4 7 16 1 R 14 4 7 16 1 M12 2 V22"},
    {"disassemble", "M8 8 L3 12 L8 16 M16 8 L21 12 L16 16 M14 5 L10 19"},
    {"rules", "M12 3 L20 6 V12 C20 17 16.5 20 12 21 C7.5 20 4 17 4 12 V6 Z M9 12 L11 14 L15 10"},
    {"patch", "M12 5 V13 M8 9 H16 M8 18 H16"},
    {"template", "R 3 4 18 16 2 M3 9 H21 M9 9 V20"},
    {"terminal", "R 3 4 18 16 2 M7 9 L11 12 L7 15 M13 15 H17"},
    {"lock", "R 5 11 14 10 2 M8 11 V8 C8 5.8 9.8 4 12 4 C14.2 4 16 5.8 16 8 V11"},
    {"unlock", "R 5 11 14 10 2 M8 11 V8 C8 5.8 9.8 4 12 4 C13.8 4 15.3 5.1 15.8 6.7"},
    {"report", "M6 3 H14 L19 8 V21 H6 Z M14 3 V8 H19 M9 13 H16 M9 17 H16"},
    {"export", "M12 3 V15 M7 8 L12 3 L17 8 M4 15 V20 H20 V15"},
    {"settings", "M4 7 H20 M4 12 H20 M4 17 H20 E 9 7 2 2 E 15 12 2 2 E 8 17 2 2"},
    {"info", "E 12 12 9 9 M12 11 V17 M12 7.4 V7.5"},
    {"folder", "M3 6 H9 L11 8 H21 V19 H3 Z M3 11 H21"},
    {"list", "M8 6 H21 M8 12 H21 M8 18 H21 M3 6 H3.1 M3 12 H3.1 M3 18 H3.1"},
    {"cancel", "E 12 12 9 9 M9 9 L15 15 M15 9 L9 15"},
    {"play", "M7 4 L19 12 L7 20 Z"},
};

QPainterPath parse(const char *d) {
    QPainterPath path;
    const char *p = d;
    char cmd = 0;
    double v[6];
    auto skip = [&]() {
        while (*p == ' ' || *p == ',') ++p;
    };
    auto number = [&](double *out) {
        skip();
        char *end = nullptr;
        *out = std::strtod(p, &end);
        const bool ok = end != p;
        p = end;
        return ok;
    };
    auto read = [&](int n) {
        for (int i = 0; i < n; ++i) {
            if (!number(&v[i])) return false;
        }
        return true;
    };
    QPointF current;
    while (true) {
        skip();
        if (!*p) break;
        if ((*p >= 'A' && *p <= 'Z')) {
            cmd = *p++;
        }
        switch (cmd) {
        case 'M':
            if (!read(2)) return path;
            current = {v[0], v[1]};
            path.moveTo(current);
            cmd = 'L';
            break;
        case 'L':
            if (!read(2)) return path;
            current = {v[0], v[1]};
            path.lineTo(current);
            break;
        case 'H':
            if (!read(1)) return path;
            current.setX(v[0]);
            path.lineTo(current);
            break;
        case 'V':
            if (!read(1)) return path;
            current.setY(v[0]);
            path.lineTo(current);
            break;
        case 'C':
            if (!read(6)) return path;
            path.cubicTo(v[0], v[1], v[2], v[3], v[4], v[5]);
            current = {v[4], v[5]};
            break;
        case 'Z':
            path.closeSubpath();
            cmd = 0;
            break;
        case 'R':
            if (!read(5)) return path;
            path.addRoundedRect(QRectF(v[0], v[1], v[2], v[3]), v[4], v[4]);
            cmd = 0;
            break;
        case 'E':
            if (!read(4)) return path;
            path.addEllipse(QPointF(v[0], v[1]), v[2], v[3]);
            cmd = 0;
            break;
        default:
            return path;
        }
    }
    return path;
}

QPixmap render(const QPainterPath &path, int logicalSize, qreal ratio, const QColor &color) {
    QPixmap pixmap(QSize(logicalSize, logicalSize) * ratio);
    pixmap.setDevicePixelRatio(ratio);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing, true);
    painter.scale(logicalSize / 24.0, logicalSize / 24.0);
    QPen pen(color, logicalSize <= 18 ? 2.2 : 1.9, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    painter.setPen(pen);
    painter.setBrush(Qt::NoBrush);
    painter.drawPath(path);
    return pixmap;
}

QHash<QString, QIcon> &cache() {
    static QHash<QString, QIcon> icons;
    return icons;
}

} // namespace

namespace Icons {

QIcon get(const QString &name) {
    auto &icons = cache();
    const auto hit = icons.constFind(name);
    if (hit != icons.constEnd()) return *hit;

    const Def *def = nullptr;
    for (const Def &candidate : kIcons) {
        if (name == QLatin1String(candidate.name)) {
            def = &candidate;
            break;
        }
    }
    if (!def) return {};

    const QPainterPath path = parse(def->path);
    const QPalette pal = QApplication::palette();
    const QColor normal = pal.color(QPalette::Active, QPalette::ButtonText);
    QColor disabled = normal;
    disabled.setAlphaF(0.38);
    const QColor active = pal.color(QPalette::Active, QPalette::Highlight);

    QIcon icon;
    for (const int size : {16, 20, 24, 32, 48}) {
        icon.addPixmap(render(path, size, 2.0, normal), QIcon::Normal, QIcon::Off);
        icon.addPixmap(render(path, size, 2.0, disabled), QIcon::Disabled, QIcon::Off);
        icon.addPixmap(render(path, size, 2.0, active), QIcon::Active, QIcon::Off);
        icon.addPixmap(render(path, size, 2.0, active), QIcon::Selected, QIcon::Off);
    }
    icons.insert(name, icon);
    return icon;
}

void refresh() {
    cache().clear();
}

QStringList names() {
    QStringList out;
    for (const Def &def : kIcons) out << QLatin1String(def.name);
    return out;
}

} // namespace Icons
