# ImPlot (vendored subset)

- Upstream: https://github.com/epezent/implot
- Version: v0.16
- License: MIT (see LICENSE)
- Source tarball: implot v0.16 release archive,
  SHA-256 961df327d8a756304d1b0a67316eebdb1111d13d559f0d3415114ec0eb30abd1
- Included: implot.h/.cpp, implot_items.cpp, implot_internal.h.
  Demo omitted.
- Local modifications: none.
- Build integration: implot.pri; requires Dear ImGui (../imgui) and
  Qt OpenGL modules. Used by the channel timeline widget drawing layer
  (src/app/channeltimeline.*) hosted in a QOpenGLWidget.
