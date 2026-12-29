$(function () {
    'use strict';

    const api = '/api/idscustomrules/';
    const form = document.getElementById('manual-rule-form');
    const modal = $('#manual-rule-modal');
    const header = ['action', 'protocol', 'source', 'sourcePort', 'direction', 'destination', 'destinationPort'];
    const fields = [...header, 'message', 'sid', 'rev', 'options'];
    const defaults = {
        enabled: '1', action: 'alert', protocol: 'http', source: 'any', sourcePort: 'any',
        direction: '->', destination: 'any', destinationPort: 'any', message: '', sid: '', rev: '1', options: ''
    };
    let manual = [];
    let revision = null;
    let editing = null;
    let busy = false;
    let fileDirty = false;

    function encode(text) {
        const bytes = new TextEncoder().encode(text);
        let binary = '';
        for (const byte of bytes) binary += String.fromCharCode(byte);
        return btoa(binary);
    }

    function decode(data) {
        return new TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from(atob(data), byte => byte.charCodeAt(0)));
    }

    function decodeManual(data) {
        const rules = data ? JSON.parse(decode(data)) : [];
        if (!Array.isArray(rules)) throw new Error('Invalid manual rule data.');
        return rules;
    }

    function setStatus(message, error = false) {
        $('#rules-status').toggleClass('text-danger', error).text(message);
    }

    function refresh() {
        const unavailable = busy || revision === null;
        $('#add-rule, #file-enabled, #file-import, #file-text, #export-file, #save-manual')
            .prop('disabled', unavailable);
        $('#save-file').prop('disabled', unavailable || !fileDirty);
        $('#validate-rules, #apply-rules').prop('disabled', unavailable || fileDirty);
        $('#manual-rule-rows button').prop('disabled', unavailable);
    }

    function post(path, data, callback) {
        busy = true;
        refresh();
        ajaxCall(api + path, data, function (response, status) {
            busy = false;
            callback(status === 'success' ? response : {message: '请求失败，请检查登录状态和系统日志。'});
            refresh();
        });
    }

    function rowButton(label, title, handler) {
        return $('<button>', {type: 'button', class: 'btn btn-default btn-xs', title: title})
            .text(label).on('click', handler);
    }

    function renderRows() {
        const query = $('#search-rules').val().trim().toLowerCase();
        const rows = $('#manual-rule-rows').empty();
        let visible = 0;
        manual.forEach(function (rule, index) {
            if (![rule.sid, rule.message, ...header.map(key => rule[key])].join(' ').toLowerCase().includes(query)) return;
            visible++;
            const enabled = rule.enabled === '1';
            const row = $('<tr>').appendTo(rows);
            const cells = [
                enabled ? '启用' : '停用', rule.sid, rule.action, rule.protocol, rule.source, rule.sourcePort,
                rule.direction, rule.destination, rule.destinationPort, rule.message
            ];
            cells.forEach(value => $('<td>').text(value).appendTo(row));
            const commands = $('<td>').appendTo(row);
            const buttons = $('<div>', {class: 'btn-group', role: 'group', 'aria-label': 'SID ' + rule.sid}).appendTo(commands);
            buttons.append(
                rowButton('编辑', '编辑规则 ' + rule.sid, () => openEditor(rule, index)),
                rowButton(enabled ? '停用' : '启用', '切换规则 ' + rule.sid, function () {
                    const updated = manual.slice();
                    updated[index] = {...rule, enabled: enabled ? '0' : '1'};
                    saveManual(updated);
                }),
                rowButton('删除', '删除规则 ' + rule.sid, function () {
                    if (window.confirm('删除 SID ' + rule.sid + '？')) {
                        saveManual(manual.filter((_, position) => position !== index));
                    }
                })
            );
        });
        if (!visible) {
            $('<tr>').append($('<td>', {colspan: 11}).text(
                manual.length ? '没有匹配的规则。' : '暂无手动规则。点击「添加规则」创建第一条。'
            )).appendTo(rows);
        }
        $('#manual-count').text('显示 ' + visible + ' / ' + manual.length + ' 条规则');
        refresh();
    }

    function formRule() {
        const rule = {enabled: form.elements.enabled.checked ? '1' : '0'};
        fields.forEach(key => { rule[key] = form.elements[key].value; });
        return rule;
    }

    function preview() {
        const rule = formRule();
        const message = rule.message.trim().replace(/[\\\";]/g, character => '\\' + character);
        const options = rule.options.trim().replace(/\r?\n/g, ' ');
        const prefix = rule.enabled === '1' ? '' : '# ';
        const ruleHeader = header.map(key => rule[key].trim()).join(' ');
        $('#manual-preview').text(prefix + ruleHeader + ' (msg:"' + message + '"; '
            + (options ? options + ' ' : '') + 'sid:' + rule.sid + '; rev:' + rule.rev + ';)');
    }

    function openEditor(rule, index) {
        editing = index;
        $('#manual-rule-title').text(index === null ? '添加规则' : '编辑规则');
        fields.forEach(key => { form.elements[key].value = rule[key]; });
        form.elements.enabled.checked = rule.enabled === '1';
        $('#option-template').val('');
        $('#manual-error').prop('hidden', true).text('');
        preview();
        modal.modal('show');
    }

    function saveManual(updated, fromEditor = false) {
        // Signatures are generated again by the server. Send editable fields only.
        const entries = updated.map(({signature, ...fields}) => fields);
        post('settings/set', {manualData: encode(JSON.stringify(entries)), revision: revision}, function (response) {
            if (response.result === 'saved') {
                revision = response.revision;
                manual = decodeManual(response.manualData);
                if (fromEditor) modal.modal('hide');
                renderRows();
                setStatus('手动规则已保存。点击「应用」部署。');
                return;
            }
            const message = response.message || '无法保存手动规则。';
            if (fromEditor) {
                $('#manual-error').prop('hidden', false).text(message);
                $('#manual-error')[0].scrollIntoView({block: 'nearest'});
            } else {
                setStatus(message, true);
            }
        });
    }

    $('#add-rule').on('click', () => openEditor(defaults, null));
    $('#search-rules').on('input', renderRows);
    modal.on('shown.bs.modal', () => form.elements.message.focus());
    $(form).on('input change', preview).on('submit', function (event) {
        event.preventDefault();
        if (busy) return;
        const updated = manual.slice();
        updated[editing === null ? updated.length : editing] = formRule();
        saveManual(updated, true);
    });
    $('#insert-option').on('click', function () {
        const template = $('#option-template').val();
        if (!template) return;
        const options = form.elements.options;
        const current = options.value.trimEnd();
        options.value = current + (current ? '\n' : '') + template;
        options.focus();
        const quotes = template.indexOf('""');
        if (quotes >= 0) {
            const position = options.value.length - template.length + quotes + 1;
            options.setSelectionRange(position, position);
        }
        preview();
    });

    function fileChanged() {
        fileDirty = true;
        setStatus('规则文件有未保存的修改。');
        refresh();
    }

    $('#file-text, #file-enabled').on('input change', fileChanged);
    $('#file-import').on('change', async function () {
        const file = this.files[0];
        if (!file) return;
        busy = true;
        refresh();
        try {
            if (file.size > 262144) throw new Error('文件超过 256 KiB。');
            const contents = new TextDecoder('utf-8', {fatal: true}).decode(await file.arrayBuffer());
            $('#file-text').val(contents);
            fileChanged();
        } catch (error) {
            setStatus('导入失败。' + error.message, true);
        } finally {
            this.value = '';
            busy = false;
            refresh();
        }
    });
    $('#export-file').on('click', function () {
        const url = URL.createObjectURL(new Blob([$('#file-text').val()], {type: 'text/plain;charset=utf-8'}));
        const link = document.createElement('a');
        link.href = url;
        link.download = 'custom-web-defense.rules';
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    $('#save-file').on('click', function () {
        post('settings/set', {
            revision: revision,
            fileData: encode($('#file-text').val()),
            enabled: $('#file-enabled').prop('checked') ? '1' : '0'
        }, function (response) {
            if (response.result === 'saved') {
                revision = response.revision;
                fileDirty = false;
                setStatus('规则文件已保存。点击「应用」部署。');
            } else {
                setStatus(response.message || '无法保存规则文件。', true);
            }
        });
    });

    function operate(action) {
        setStatus(action === 'validate' ? '正在校验规则…' : '正在应用规则…');
        $('#rule-details').prop({hidden: true, open: false});
        post('service/' + action, {revision: revision}, function (response) {
            const success = response.result === 'ok';
            let message = response.message || '规则操作失败。';
            if (success && action === 'validate') message = '已通过 Suricata 校验。';
            if (success && action === 'apply') {
                message = response.reload_requested ? '规则已部署，已请求 Suricata 重载。' : '规则已部署。Suricata 当前未运行。';
            }
            const [summary, ...lines] = message.split('\n');
            const log = response.log || lines.join('\n');
            setStatus(summary, !success);
            $('#rule-log').text(log);
            $('#rule-details').prop({hidden: !log, open: !success && Boolean(log)});
        });
    }

    $('#validate-rules').on('click', () => operate('validate'));
    $('#apply-rules').on('click', () => operate('apply'));
    ajaxGet(api + 'settings/get', {}, function (data, status) {
        try {
            if (status !== 'success' || !data.revision) throw new Error('No saved configuration.');
            manual = decodeManual(data.manualData);
            $('#file-text').val(decode(data.fileData));
            $('#file-enabled').prop('checked', data.enabled === '1');
            revision = data.revision;
            setStatus('已载入保存的规则。');
        } catch (error) {
            setStatus('无法载入规则配置。', true);
        }
        renderRows();
    });
});
