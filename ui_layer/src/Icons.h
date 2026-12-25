#pragma once

#include <QIcon>
#include <QString>

/// HexBridge's built-in icon set: monochrome line icons on a 24 px grid, drawn
/// with the active palette so they stay readable on every theme and scale
/// cleanly on any screen density. No image files and no emoji.
namespace Icons {

/// The icon called `name` (see Icons.cpp for the list); a null icon if unknown.
QIcon get(const QString &name);

/// Forget the cached pixmaps; call after the palette or theme changed.
void refresh();

/// Names of all icons, for tests and tooling.
QStringList names();

} // namespace Icons
