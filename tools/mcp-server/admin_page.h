/// @file admin_page.h
/// @brief MCP 工具管理网页(单文件 HTML,内联 CSS/JS,无外部资源)
#ifndef BPLC_MCP_ADMIN_PAGE_H
#define BPLC_MCP_ADMIN_PAGE_H

#include <QByteArray>
#include <QString>

/// @brief 管理页 HTML;default_language 为 en/zh(页面内可切换)
QByteArray admin_page_html(const QString& default_language);

#endif  // BPLC_MCP_ADMIN_PAGE_H
