/// @file commconfigdialog.h
/// @brief 通讯口/数据源设置对话框
#ifndef BPLC_COMMCONFIGDIALOG_H
#define BPLC_COMMCONFIGDIALOG_H

#include <QDialog>
#include "serialreader.h"
#include "serialwatch.h"

class QComboBox;
class QLineEdit;
class QPushButton;
class QCheckBox;

class CommConfigDialog : public QDialog {
    Q_OBJECT
public:
    explicit CommConfigDialog(QWidget* parent = nullptr,
                              const ReaderConfig& initial = ReaderConfig());

    ReaderConfig config() const { return m_cfg; }

    /// @brief 串口列表自动刷新(对话框开着时拔插即更新,保留当前选择/输入)
    void refresh_ports(const SerialSnapshot& snapshot);

signals:
    /// @brief 主题切换(深色?)→ 供主界面通知插件跟随 BPLC_THEME
    void theme_changed(bool dark);

private slots:
    void on_browse_file();
    void on_source_type_changed();
    void on_accept();

private:
    void build_ui();
    void load_initial(const ReaderConfig& c);

    QComboBox*    m_cmb_source_type;
    QComboBox*    m_cmb_port_name;
    QComboBox*    m_cmb_baud_rate;
    QComboBox*    m_cmb_data_bits;
    QComboBox*    m_cmb_stop_bits;
    QComboBox*    m_cmb_parity;
    QLineEdit*    m_edt_file_path;
    QPushButton*  m_btn_browse;
    QCheckBox*    m_chk_auto_check;
    QCheckBox*    m_chk_serial_notify;  ///< 串口拔插系统通知开关
    QComboBox*    m_cmb_protocol;   ///< 协议选择(国网 GW_2022 / 南网 NW_2021)

    ReaderConfig  m_cfg;
};

#endif  // BPLC_COMMCONFIGDIALOG_H
