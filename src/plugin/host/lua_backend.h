/// @file lua_backend.h
/// @brief LuaBackend:内嵌 Lua 5.4 运行 Lua 插件
/// @details Lua 插件 API v1(与 JS API 对齐,表用 {}):
///   function get_info() -> { protocolId = "X", displayName = "..." }
///   function parse(frame) -> {
///     accept = true, rejectReason = "...", summary = "...",
///     mpdu = { frameType = 1, srcTei = 2, dstTei = 3 },
///     fields = { { name="..", value="..", relStart=0, relLen=1,
///                   children = { ... } }, ... }
///   }
///   frame = { data = {byte,...}, rawWire = {byte,...}, arrivalUs = number,
///             index = number,     -- 主程序帧序号(1-based;0=独立测试无解码)
///             epochMs = number,    -- 解析出的帧时刻(epoch ms)
///             topoEvent = evt/nil } -- 本帧的拓扑事件,无事件时为 nil
/// 拓扑事件(主解析器产出,挂在 frame.topoEvent,单入口,无独立侧信道):
///   evt = {
///     kind = "discoverList"|"assocReq"|"assocCnf"|"assocGatherInd"|"assocInd"|
///            "changeProxyReq"|"changeProxyCnf"|"leaveInd"|"successRate"|
///            "ccoRestart"|"staRestart"|"other",
///     nid = number, ccoMac = "aa:bb:cc:dd:ee:ff" 或 nil,  -- nil=本事件不带 CCO
///     nodes = { { tei, mac }, ... },
///     routes = { { child, parent }, ... },
///     upRoutes = { { sta, nextHop }, ... },  -- 仅 RouteType=3 代理主路径
///     discoverSrcTei = number, neighborTeis = { tei, ... },
///     leaves = { "aa:bb:..", ... },
///     commRates = { { tei, down, up }, ... },
///     isRf = bool, restartCount = number,  -- -1=未知
///     desc = string, epochMs = number, frameIndex = number
///   }
/// 主界面控制(Phase4):
///   host.jumpToFrame(frameIndex)  -- 主帧列表定位到指定帧(选中+居中)
/// 主界面 → 插件通知:
///   host.sendPluginMessage(toName, topic, text)  -- 插件间通讯:按插件
///     名发消息(主进程总线中转,目标不存在静默丢弃);text 按字节原样
///     发送(Lua 字符串是字节串,含 NUL 不截断);主进程限额 512 KiB/条、
///     100 条/秒/发送方,超限静默丢弃
///   on_plugin_message(from, topic, text)  -- 收到其他插件的总线消息;
///     text 为 payload 字节原样;未定义时静默忽略
///   on_dissect_reset()  -- A-9:新采集/回放/协议切换/导入重建时通知清
///     跨帧状态;未定义时静默忽略
///   on_frame_selected(frameIndex, forceHistory)  -- 主帧列表选中变化;
///     forceHistory=true 时强制历史冻结(双击),否则插件按是否为最新帧
///     自行决定 live/历史;未定义时静默忽略
/// @note 安全边界是进程隔离 + 受限标准库(无 io/debug/os.execute,require 限插件目录,
///       拒字节码);每次脚本调用有指令预算(默认 2 亿条,超限抛 Lua 错误)。
#ifndef BPLC_LUA_BACKEND_H
#define BPLC_LUA_BACKEND_H

#include "plugin_backend.h"

#include <functional>
#include <memory>

struct lua_State;
struct LuaBudget;

/// @brief Lua 插件后端
class LuaBackend : public IPluginBackend {
public:
    LuaBackend();
    ~LuaBackend() override;

    bool initialize(const PluginManifest& m, QString* err) override;
    void shutdown() override;
    QString protocol_id() const override;
    ParseResult parse(const BplcFrame& frame, MsduState& msdu,
                      const ParseFilter& filter, QString* err) override;
    void set_display_context(const DisplayContext& ctx) override {
        m_display = ctx;
    }
    // topoEvent 挂在 parse(frame) 的 frame.topoEvent 上(单入口,无独立侧信道)

    // ---- 图形(Phase3) ----
    bool has_graphics() const override;
    QSize graphics_preferred_size() const override;
    QImage render_graphics(int w, int h, QString* err) override;
    bool handle_graphics_event(const GraphicsEvent& e, QString* err) override;

    // ---- 脚本函数调用 ----
    QString call_text_function(const char* name, QString* err) override;

    /// @brief sandbox_plugin_path 调用次数(仅探针用:断言单次解析)
    static int sandbox_path_resolve_count();
    /// @brief 复位 sandbox_path_resolve_count(仅探针用)
    static void reset_sandbox_path_resolve_count();

    // ---- 主界面 → 插件通知 ----
    /// @brief 调用脚本全局函数 on_frame_selected(frameIndex, forceHistory)
    void notify_frame_selected(qint64 frameIndex, bool force_history) override;
    /// @brief A-1 feed:调用脚本全局函数 on_msdu_info(msdu)
    /// @details 只发给声明了 subscribe_msdu_info 的插件;函数未定义时静默
    ///          忽略。msdu 形状与 JS 的 on_msdu_info 对齐(脚本 proto 桥
    ///          push_feed_lua:proto 全字段 + 旧 feed 别名,null 为 nil;
    ///          无字段树、无原始 MSDU 体)。须快速返回。
    void on_msdu_info(const MsduInfo& msdu,
                      const plugin_ipc::MsduFeedMeta& meta) override;
    /// @brief A-2:调用脚本全局函数 on_parser_activated(active)
    /// @details 只发给声明了 provides_windows 的插件;函数未定义时静默
    ///          忽略。须快速返回(通知,无回复)。
    void on_parser_activated(bool active) override;
    /// @brief A-9:调用脚本全局函数 on_dissect_reset()
    /// @details 函数未定义时静默忽略。须快速返回(通知,无回复)。
    void on_dissect_reset() override;
    /// @brief 插件间通讯:调用脚本全局函数 on_plugin_message(from, topic, text)
    /// @details text 为 payload 字节原样(pushlstring,含 NUL/非 UTF-8
    ///          不截断不替换)。函数未定义时静默忽略。须快速返回
    ///          (通知,无回复)。
    void on_plugin_message(const QString& from, const QString& topic,
                           const QByteArray& payload) override;

private:
    /// @brief 在 lua_pcall 内执行 body(经 C 函数 protected_entry);body 中未被内层
    ///        pcall 接住的 Lua 错误回到这一层,返回 false 并给出错误,状态一致、插件仍可用
    ///        (不再用 lua_atpanic + setjmp/longjmp,越过 C++ 栈帧会跳过析构)
    bool run_protected(const std::function<void()>& body, QString* err);
    bool initialize_impl(const PluginManifest& m, QString* err);
    ParseResult parse_impl(const BplcFrame& frame, MsduState& msdu,
                           const ParseFilter& filter, QString* err);
    QImage render_graphics_impl(int w, int h, QString* err);
    bool handle_graphics_event_impl(const GraphicsEvent& e, QString* err);
    QString call_text_function_impl(const char* name, QString* err);
    void notify_frame_selected_impl(qint64 frameIndex, bool force_history);
    void on_msdu_info_impl(const MsduInfo& msdu,
                           const plugin_ipc::MsduFeedMeta& meta);
    void on_parser_activated_impl(bool active);
    void on_dissect_reset_impl();
    void on_plugin_message_impl(const QString& from, const QString& topic,
                                const QByteArray& payload);

    /// @brief Lua fields 表(数组) → MsduFieldNode 树(递归)。表在栈顶
    bool convert_fields(QVector<MsduFieldNode>* out, QString* err, int depth = 0);
    /// @brief 取表字段的字符串/整数(字段不存在给缺省)
    QString table_str(const char* key, const QString& d = QString());
    quint64 table_uint(const char* key, quint64 d = 0);

    lua_State* m_lua = nullptr;
    std::unique_ptr<LuaBudget> m_budget;  ///< 每次调用的指令预算(count hook 读写)
    bool m_has_graphics = false;
    QString m_plugin_dir;  ///< 插件目录(设置/环境变量用)
    QString m_protocol_id;
    QString m_display_name;
    DisplayContext m_display;  ///< parse 前宿主注入(frame.displayContext)
};

#endif // BPLC_LUA_BACKEND_H
