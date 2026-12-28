/// @file commconfigdialog.cpp
/// @brief 通讯口配置对话框实现
#include "commconfigdialog.h"
#include "i18n.h"
#include "appconfig.h"
#include "theme.h"
#include "protocolfactory.h"   // registered_protocols():协议下拉框取自协议注册表

#include <QComboBox>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QCheckBox>
#include <QLabel>
#include <QLocale>
#include <QGroupBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QGridLayout>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QDialogButtonBox>
#include <QStringList>
#include <QSerialPortInfo>
#include <QSettings>
#include <QSerialPort>
#include <QSignalBlocker>

CommConfigDialog::CommConfigDialog(QWidget* parent, const ReaderConfig& initial)
    : QDialog(parent),
      m_cmb_source_type(nullptr), m_cmb_port_name(nullptr),
      m_cmb_baud_rate(nullptr), m_cmb_data_bits(nullptr),
      m_cmb_stop_bits(nullptr), m_cmb_parity(nullptr),
      m_edt_file_path(nullptr), m_btn_browse(nullptr),
      m_chk_auto_check(nullptr), m_chk_serial_notify(nullptr),
      m_cmb_protocol(nullptr) {
    setWindowTitle(trl::L("通讯口设置"));
    setMinimumWidth(420);
    m_cfg = initial;          // 必须承接传入配置:非串口分支只改 mode/file,
                              // 串口字段(名/波特率)保留 initial,避免回退默认值
    build_ui();
    load_initial(initial);
}

void CommConfigDialog::build_ui() {
    auto* root = new QVBoxLayout(this);
    // 显式内容边距:主题 QSS 下各 style 默认布局边距不一致(深色会额外缩进
    // ~12px),统一后两主题显示对齐
    root->setContentsMargins(11, 11, 11, 11);
    root->setSpacing(8);

    auto* src_group = new QGroupBox(trl::L("数据源类型"), this);
    auto* src_lay = new QHBoxLayout(src_group);
    m_cmb_source_type = new QComboBox(src_group);
    m_cmb_source_type->addItem(trl::L("实时串口"),       int(ReaderMode::SerialPort));
    m_cmb_source_type->addItem(trl::L("文件回放 (.bin)"), int(ReaderMode::FilePlayback));
    m_cmb_source_type->addItem(trl::L("裸 hex 文本"),    int(ReaderMode::RawHex));
    src_lay->addWidget(new QLabel(trl::L("类型:"), src_group));
    src_lay->addWidget(m_cmb_source_type, 1);
    root->addWidget(src_group);

    auto* port_group = new QGroupBox(trl::L("串口参数"), this);
    auto* port_form = new QFormLayout(port_group);

    m_cmb_port_name = new QComboBox(port_group);
    m_cmb_port_name->setEditable(true);
    // 左对齐且光标回首:条目为口名加描述的长文本,宽度不足时右滚会把
    // 起始口名挤出可视区;最小宽度保证口名与描述主体完整显示
    m_cmb_port_name->lineEdit()->setAlignment(
        Qt::AlignLeft | Qt::AlignVCenter);
    m_cmb_port_name->setMinimumWidth(280);
    {
        SerialSnapshot snapshot;
        for (const auto& p : QSerialPortInfo::availablePorts()) {
            QString description = p.description().trimmed();
            if (description.isEmpty()) description = p.manufacturer().trimmed();
            snapshot.append({p.portName(), description});
        }
        refresh_ports(serial_watch::normalized(snapshot));
        if (m_cmb_port_name->count() == 0) {
            // 无可用串口时给手工常用口名兜底(可编辑,插上后列表自动刷新)
            m_cmb_port_name->addItem("COM1");
            m_cmb_port_name->addItem("COM3");
            m_cmb_port_name->addItem("/dev/ttyUSB0");
        }
    }

    m_cmb_baud_rate = new QComboBox(port_group);
    m_cmb_baud_rate->setEditable(true);
    m_cmb_baud_rate->addItems({"9600", "19200", "38400", "57600", "115200",
                               "230400", "460800", "921600", "1500000", "2000000"});

    m_cmb_data_bits = new QComboBox(port_group);
    m_cmb_data_bits->addItems({"5", "6", "7", "8"});
    m_cmb_data_bits->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_cmb_data_bits->setMinimumContentsLength(3);

    m_cmb_stop_bits = new QComboBox(port_group);
    m_cmb_stop_bits->addItems({"1", "1.5", "2"});
    m_cmb_stop_bits->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_cmb_stop_bits->setMinimumContentsLength(3);

    m_cmb_parity = new QComboBox(port_group);
    m_cmb_parity->addItem(trl::L("无"),     int(QSerialPort::NoParity));
    m_cmb_parity->addItem(trl::L("奇"),     int(QSerialPort::OddParity));
    m_cmb_parity->addItem(trl::L("偶"),     int(QSerialPort::EvenParity));
    m_cmb_parity->addItem(trl::L("标记"),   int(QSerialPort::MarkParity));
    m_cmb_parity->addItem(trl::L("空"),     int(QSerialPort::SpaceParity));
    m_cmb_parity->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_cmb_parity->setMinimumContentsLength(4);

    port_form->addRow(trl::L("串口:"),   m_cmb_port_name);
    port_form->addRow(trl::L("波特率:"), m_cmb_baud_rate);
    port_form->addRow(trl::L("数据位:"), m_cmb_data_bits);
    port_form->addRow(trl::L("停止位:"), m_cmb_stop_bits);
    port_form->addRow(trl::L("校验位:"), m_cmb_parity);

    root->addWidget(port_group);

    auto* file_group = new QGroupBox(trl::L("文件参数"), this);
    auto* file_lay = new QHBoxLayout(file_group);
    m_edt_file_path = new QLineEdit(file_group);
    m_btn_browse = new QPushButton(trl::L("浏览..."), file_group);
    file_lay->addWidget(new QLabel(trl::L("路径:"), file_group));
    file_lay->addWidget(m_edt_file_path, 1);
    file_lay->addWidget(m_btn_browse);
    root->addWidget(file_group);

    auto* opt_group = new QGroupBox(trl::L("其他"), this);
    auto* opt_lay = new QVBoxLayout(opt_group);

    // 语言/Language:auto=跟随系统 / zh=中文 / en=English(config.ini general/lang)
    auto* lang_row = new QHBoxLayout;
    lang_row->addWidget(new QLabel(trl::L("语言/Language:"), opt_group));
    auto* cmb_lang = new QComboBox(opt_group);
    cmb_lang->addItem(trl::L("跟随系统"), QStringLiteral("auto"));
    cmb_lang->addItem(trl::L("中文"),     QStringLiteral("zh"));
    cmb_lang->addItem(QStringLiteral("English"), QStringLiteral("en"));
    cmb_lang->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    cmb_lang->setMinimumContentsLength(10);
    lang_row->addWidget(cmb_lang);
    lang_row->addStretch(1);
    opt_lay->addLayout(lang_row);

    // 主题/Theme:dark=深色(QDarkStyleSheet)/ light=浅色(config.ini general/theme)
    auto* theme_row = new QHBoxLayout;
    theme_row->addWidget(new QLabel(trl::L("主题/Theme:"), opt_group));
    auto* cmb_theme = new QComboBox(opt_group);
    cmb_theme->addItem(trl::L("跟随系统"), QStringLiteral("auto"));
    cmb_theme->addItem(trl::L("深色"), QStringLiteral("dark"));
    cmb_theme->addItem(trl::L("浅色"), QStringLiteral("light"));
    cmb_theme->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    cmb_theme->setMinimumContentsLength(8);
    theme_row->addWidget(cmb_theme);
    theme_row->addStretch(1);
    opt_lay->addLayout(theme_row);

    // 启动时自动检查更新(config.ini general/auto_check,默认开启)
    m_chk_auto_check = new QCheckBox(trl::L("启动时自动检查更新"), opt_group);
    opt_lay->addWidget(m_chk_auto_check);
    m_chk_auto_check->setChecked(appcfg::auto_check());
    connect(m_chk_auto_check, &QCheckBox::toggled, this,
            [](bool on) { appcfg::set_auto_check(on); });

    // 串口拔插系统通知(config.ini app/serial_notify,默认开启;
    // 关闭只关拔插通知,采集中串口断开仍停采集并提示)
    m_chk_serial_notify = new QCheckBox(trl::L("串口拔插系统通知"), opt_group);
    opt_lay->addWidget(m_chk_serial_notify);
    m_chk_serial_notify->setChecked(appcfg::serial_notify());
    connect(m_chk_serial_notify, &QCheckBox::toggled, this,
            [](bool on) { appcfg::set_serial_notify(on); });

    // 协议/Protocol:列表完全来自协议注册表(IProtocolProvider 自述 id/显示名/排序)
    // 界面不硬编码任何协议名;插件协议按其 plugin.json 的 display_name 显示
    auto* proto_row = new QHBoxLayout;
    proto_row->addWidget(new QLabel(trl::L("协议/Protocol:"), opt_group));
    m_cmb_protocol = new QComboBox(opt_group);
    for (const ProtocolProviderPtr& p : registered_protocols()) {
        if (!p) continue;
        // 英文名由协议自己提供,这里只做登记:界面不再维护协议中英对照表
        trl::register_en(p->display_name_zh().toUtf8().constData(),
                         p->display_name_en().toUtf8().constData());
        m_cmb_protocol->addItem(trl::L(p->display_name_zh()), p->id().toLower());
    }
    m_cmb_protocol->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_cmb_protocol->setMinimumContentsLength(12);
    proto_row->addWidget(m_cmb_protocol);
    proto_row->addStretch(1);
    opt_lay->addLayout(proto_row);

    // 恢复已保存协议并放在 connect 之前;变更即写回 config.ini
    const QString saved_proto = appcfg::protocol();
    int proto_idx = m_cmb_protocol->findData(saved_proto);
    if (proto_idx < 0 && !saved_proto.isEmpty()) {
        // config.ini 里的协议当前未注册(插件未加载/已卸载):补一项显示实际配置,
        // 避免下拉框静默回落到第一项、与实际使用的解析器不符
        m_cmb_protocol->addItem(saved_proto, saved_proto);
        proto_idx = m_cmb_protocol->count() - 1;
    }
    if (proto_idx >= 0) m_cmb_protocol->setCurrentIndex(proto_idx);
    connect(m_cmb_protocol, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this](int) {
        appcfg::set_protocol(m_cmb_protocol->currentData().toString());
    });

    root->addWidget(opt_group);

    // 恢复已保存主题并放在 connect 之前;变更即保存并即时全局应用
    const QString saved_theme = appcfg::theme();
    const int theme_idx = cmb_theme->findData(saved_theme);
    if (theme_idx >= 0) cmb_theme->setCurrentIndex(theme_idx);
    connect(cmb_theme, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this, cmb_theme](int) {
        const QString v = cmb_theme->currentData().toString();
        appcfg::set_theme(v);
        theme::apply(v);        // 样式表全局应用,即时生效
        // 通知主界面/插件跟随主题(与 local_plugin_engine 的 ui_dark 判断一致)
        const bool dark = (v == QLatin1String("dark")) ||
                          (v != QLatin1String("light") &&
                           theme::resolve_auto() == QLatin1String("dark"));
        emit theme_changed(dark);
    });

    // 恢复已保存语言并放在 connect 之前(避免打开对话框即弹提示);
    // 变更即保存并立即 trl::set_enabled,窗口 chrome 重启后完全生效
    const QString saved_lang = appcfg::lang();
    const int lang_idx = cmb_lang->findData(saved_lang);
    if (lang_idx >= 0) cmb_lang->setCurrentIndex(lang_idx);
    connect(cmb_lang, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this, cmb_lang](int) {
        const QString v = cmb_lang->currentData().toString();
        appcfg::set_lang(v);
        bool en = false;
        if (v == QLatin1String("en")) {
            en = true;
        } else if (v == QLatin1String("zh")) {
            en = false;
        } else {  // auto:跟随系统(系统为中文 → 中文,否则英文)
            en = QLocale::system().language() != QLocale::Chinese;
        }
        trl::set_enabled(en);
        QMessageBox::information(this, trl::L("语言"),
                                 trl::L("重启后界面语言完全生效"));
    });

    auto* btn_box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    btn_box->button(QDialogButtonBox::Ok)->setText(trl::L("开始捕获"));
    btn_box->button(QDialogButtonBox::Cancel)->setText(trl::L("取消"));
    root->addWidget(btn_box);

    connect(m_btn_browse, &QPushButton::clicked, this, &CommConfigDialog::on_browse_file);
    connect(m_cmb_source_type,
            qOverload<int>(&QComboBox::currentIndexChanged),
            this, &CommConfigDialog::on_source_type_changed);
    connect(btn_box, &QDialogButtonBox::accepted, this, &CommConfigDialog::on_accept);
    connect(btn_box, &QDialogButtonBox::rejected, this, &QDialog::reject);

    on_source_type_changed();
}

/// @brief 用最新枚举快照重填串口下拉框,保留当前选择/手工输入
/// @details 对话框开着时由 SerialPortWatcher::snapshot_changed 驱动;
///          当前口被拔出时保留其口名文本(重新插上后自动回到列表),
///          不擅自改选别的口,避免误采其它设备。
void CommConfigDialog::refresh_ports(const SerialSnapshot& snapshot) {
    if (!m_cmb_port_name) return;
    const QString current_data = m_cmb_port_name->currentData().toString();
    const QString current_text = m_cmb_port_name->currentText();
    const QString keep_name = !current_data.isEmpty()
        ? current_data : current_text.section(QStringLiteral(" - "), 0, 0).trimmed();
    QSignalBlocker blocker(m_cmb_port_name);
    m_cmb_port_name->clear();
    for (const SerialPortEntry& e : snapshot) {
        const QString label = e.description.isEmpty()
            ? e.name : e.name + QStringLiteral(" - ") + e.description;
        m_cmb_port_name->addItem(label, e.name);
    }
    const int idx = keep_name.isEmpty() ? -1 : m_cmb_port_name->findData(keep_name);
    if (idx >= 0) {
        m_cmb_port_name->setCurrentIndex(idx);
    } else if (!keep_name.isEmpty()) {
        m_cmb_port_name->setEditText(keep_name);
    }
    m_cmb_port_name->lineEdit()->setCursorPosition(0);
}

void CommConfigDialog::load_initial(const ReaderConfig& c) {
    int idx = m_cmb_source_type->findData(int(c.mode));
    if (idx >= 0) m_cmb_source_type->setCurrentIndex(idx);

    if (!c.serial_name.isEmpty()) {
        int pidx = m_cmb_port_name->findData(c.serial_name);
        if (pidx >= 0) m_cmb_port_name->setCurrentIndex(pidx);
        else m_cmb_port_name->setEditText(c.serial_name);
        m_cmb_port_name->lineEdit()->setCursorPosition(0);
    }
    m_cmb_baud_rate->setEditText(QString::number(c.baud_rate));
    m_cmb_data_bits->setCurrentText("8");
    m_cmb_stop_bits->setCurrentText("1");
    m_cmb_parity->setCurrentIndex(0);

    m_edt_file_path->setText(c.file_path);

    on_source_type_changed();
}

void CommConfigDialog::on_source_type_changed() {
    const ReaderMode mode = ReaderMode(m_cmb_source_type->currentData().toInt());
    bool is_serial = (mode == ReaderMode::SerialPort);
    bool is_file   = (mode != ReaderMode::SerialPort);

    QGroupBox* port_group = qobject_cast<QGroupBox*>(m_cmb_port_name->parentWidget()->parentWidget());
    if (port_group) port_group->setEnabled(is_serial);

    QGroupBox* file_group = qobject_cast<QGroupBox*>(m_edt_file_path->parentWidget()->parentWidget());
    if (file_group) file_group->setEnabled(is_file);
}

void CommConfigDialog::on_browse_file() {
    const ReaderMode mode = ReaderMode(m_cmb_source_type->currentData().toInt());
    QString filter;
    if (mode == ReaderMode::FilePlayback)
        filter = trl::L("二进制文件 (*.bin *.bin.zip *.zip);;所有 (*.*)");
    else
        filter = trl::L("Hex 文本 (*.txt *.hex *.txt.zip *.hex.zip *.zip);;所有 (*.*)");
    QString f = QFileDialog::getOpenFileName(this, trl::L("选择文件"), "", filter);
    if (!f.isEmpty()) m_edt_file_path->setText(f);
}

void CommConfigDialog::on_accept() {
    const ReaderMode mode = ReaderMode(m_cmb_source_type->currentData().toInt());
    m_cfg.mode = mode;

    if (mode == ReaderMode::SerialPort) {
        m_cfg.serial_name = m_cmb_port_name->currentData().toString();
        if (m_cfg.serial_name.isEmpty())
            m_cfg.serial_name = m_cmb_port_name->currentText().section(' ', 0, 0);

        m_cfg.baud_rate = m_cmb_baud_rate->currentText().toInt();
    } else {
        m_cfg.file_path = m_edt_file_path->text().trimmed();
        if (m_cfg.file_path.isEmpty()) {
            m_edt_file_path->setFocus();
            return;
        }
    }
    accept();
}
namespace {
// 中→英注册(文件级:通讯口设置对话框 + 语言选择)
struct I18nRegCommConfig {
    I18nRegCommConfig() {
        trl::register_en("通讯口设置", "Serial Port Settings");
        trl::register_en("数据源类型", "Data Source Type");
        trl::register_en("实时串口", "Live Serial Port");
        trl::register_en("文件回放 (.bin)", "File Replay (.bin)");
        trl::register_en("裸 hex 文本", "Raw Hex Text");
        trl::register_en("类型:", "Type:");
        trl::register_en("串口参数", "Serial Port Parameters");
        trl::register_en("串口:", "Serial Port:");
        trl::register_en("波特率:", "Baud Rate:");
        trl::register_en("数据位:", "Data Bits:");
        trl::register_en("停止位:", "Stop Bits:");
        trl::register_en("校验位:", "Parity:");
        trl::register_en("无", "None");
        trl::register_en("奇", "Odd");
        trl::register_en("偶", "Even");
        trl::register_en("标记", "Mark");
        trl::register_en("空", "Space");
        trl::register_en("文件参数", "File Parameters");
        trl::register_en("浏览...", "Browse...");
        trl::register_en("路径:", "Path:");
        trl::register_en("其他", "Other");
        trl::register_en("启动时自动检查更新", "Auto-check for updates at startup");
        trl::register_en("串口拔插系统通知", "System notification on serial port plug/unplug");
        trl::register_en("开始捕获", "Start Capture");
        trl::register_en("取消", "Cancel");
        trl::register_en("二进制文件 (*.bin *.bin.zip *.zip);;所有 (*.*)",
                         "Binary files (*.bin *.bin.zip *.zip);;All files (*.*)");
        trl::register_en("Hex 文本 (*.txt *.hex *.txt.zip *.hex.zip *.zip);;所有 (*.*)",
                         "Hex text (*.txt *.hex *.txt.zip *.hex.zip *.zip);;All files (*.*)");
        trl::register_en("选择文件", "Select File");
        trl::register_en("语言/Language:", "Language:");
        trl::register_en("跟随系统", "Follow system");
        trl::register_en("中文", "Chinese");
        trl::register_en("语言", "Language");
        trl::register_en("重启后界面语言完全生效",
                         "UI language fully applies after restart");
        trl::register_en("协议/Protocol:", "Protocol:");
        trl::register_en("主题/Theme:", "Theme:");
        trl::register_en("深色", "Dark");
        trl::register_en("浅色", "Light");
        // 协议名(中/英)由 IProtocolProvider 提供,填充协议列表时登记,不在此硬编码
    }
};
const I18nRegCommConfig g_i18n_reg_commconfig;
}  // namespace
