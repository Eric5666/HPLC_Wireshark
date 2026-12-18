/// @file frame_wrap_launcher.h
/// @brief 工具菜单拉起报文封装工具 frame_wrap(Python/tkinter GUI,独立进程)
/// @details 脚本随包分发:Windows 安装目录 tools/frame_wrap/,
///          Linux 压缩包/AppImage 包根 tools/frame_wrap/(主程序在 usr/bin)。
///          点击即以系统 Python 分离启动,不阻塞主界面。
#ifndef BPLC_FRAME_WRAP_LAUNCHER_H
#define BPLC_FRAME_WRAP_LAUNCHER_H

class QMenu;
class QWidget;

namespace frame_wrap {

/// @brief 在已有「工具」菜单尾部加「报文封装工具」入口
void add_to_menu(QMenu* menu, QWidget* window);

/// @brief 定位脚本并分离启动;失败弹窗说明试过的路径与安装提示
void launch(QWidget* window);

}  // namespace frame_wrap

#endif  // BPLC_FRAME_WRAP_LAUNCHER_H
