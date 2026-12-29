<link rel="stylesheet" href="/ui/css/idscustomrules.css?v=0.2.2">
<div id="ids-custom-rules" class="content-box">
    <ul class="nav nav-tabs" role="tablist">
        <li class="active" role="presentation"><a href="#manual-rules" data-toggle="tab" role="tab">手动规则</a></li>
        <li role="presentation"><a href="#rules-file" data-toggle="tab" role="tab">规则文件</a></li>
    </ul>
    <div class="tab-content" style="padding-top: 16px">
        <section id="manual-rules" class="tab-pane active" role="tabpanel">
            <div class="ids-rules-toolbar">
                <button id="add-rule" type="button" class="btn btn-primary" disabled>
                    <i class="fa fa-plus" aria-hidden="true"></i> 添加规则
                </button>
                <label for="search-rules" class="sr-only">搜索手动规则</label>
                <input id="search-rules" type="search" class="form-control" placeholder="按 SID、描述或地址搜索">
            </div>
            <div class="table-responsive">
                <table class="table table-striped table-bordered">
                    <thead><tr>
                        <th scope="col">状态</th><th scope="col">SID</th><th scope="col">动作</th>
                        <th scope="col">协议</th><th scope="col">源</th><th scope="col">源端口</th>
                        <th scope="col">方向</th><th scope="col">目标</th><th scope="col">目标端口</th>
                        <th scope="col">描述</th><th scope="col">操作</th>
                    </tr></thead>
                    <tbody id="manual-rule-rows"></tbody>
                </table>
            </div>
            <p id="manual-count" class="text-muted" aria-live="polite"></p>
        </section>

        <section id="rules-file" class="tab-pane" role="tabpanel">
            <div class="checkbox">
                <label><input id="file-enabled" type="checkbox" disabled> 启用此规则文件</label>
            </div>
            <div class="form-group">
                <label for="file-import">导入 .rules 文件（UTF-8，最大 256 KiB）</label>
                <input id="file-import" type="file" accept=".rules,text/plain" disabled>
            </div>
            <div class="form-group">
                <label for="file-text">规则正文（一行一条）</label>
                <textarea id="file-text" class="form-control" rows="18" spellcheck="false" wrap="off"
                          style="font-family: monospace; white-space: pre" disabled></textarea>
            </div>
            <button id="save-file" type="button" class="btn btn-default" disabled>保存规则文件</button>
            <button id="export-file" type="button" class="btn btn-default" disabled>导出规则文件</button>
        </section>
    </div>

    <hr>
    <button id="validate-rules" type="button" class="btn btn-default" disabled>校验已保存规则</button>
    <button id="apply-rules" type="button" class="btn btn-primary" disabled>应用</button>
    <span id="rules-status" role="status" style="margin-left: 8px"></span>
    <p class="text-muted" style="margin-top: 8px">
        应用会部署已启用的手动规则和规则文件。重启时也会恢复已保存的配置。阻断需要启用 IPS。
    </p>
    <details id="rule-details" hidden>
        <summary>查看 Suricata 校验日志</summary>
        <pre id="rule-log" style="max-height: 350px; white-space: pre-wrap"></pre>
    </details>
</div>

<div id="manual-rule-modal" class="modal fade" tabindex="-1" role="dialog" aria-labelledby="manual-rule-title">
    <div class="modal-dialog modal-lg" role="document">
        <form id="manual-rule-form" class="modal-content">
            <div class="modal-header">
                <button type="button" class="close" data-dismiss="modal" aria-label="关闭">&times;</button>
                <h4 id="manual-rule-title" class="modal-title">添加规则</h4>
            </div>
            <div class="modal-body">
                <div id="manual-error" class="alert alert-danger" role="alert" hidden></div>
                <div class="ids-form-row ids-enabled-row">
                    <label for="rule-enabled">启用规则</label>
                    <input id="rule-enabled" name="enabled" type="checkbox">
                </div>
                <div class="ids-form-row">
                    <label for="rule-message">描述（msg）</label>
                    <input id="rule-message" name="message" type="text" class="form-control" maxlength="256" required>
                </div>
                <div class="ids-form-row">
                    <label for="rule-action">动作</label>
                    <select id="rule-action" name="action" class="form-control">
                        <option value="alert">告警 (alert)</option><option value="drop">丢弃 (drop)</option>
                        <option value="pass">跳过检测 (pass)</option><option value="reject">拒绝 (reject)</option>
                        <option value="rejectsrc">拒绝源 (rejectsrc)</option>
                        <option value="rejectdst">拒绝目标 (rejectdst)</option>
                        <option value="rejectboth">拒绝两端 (rejectboth)</option>
                    </select>
                </div>
                <div class="ids-form-row">
                    <label for="rule-protocol">协议</label>
                    <input id="rule-protocol" name="protocol" type="text" class="form-control" list="rule-protocols" maxlength="64" required>
                    <datalist id="rule-protocols">
                        <option value="ip"><option value="tcp"><option value="udp"><option value="icmp">
                        <option value="http"><option value="http1"><option value="http2"><option value="tls">
                        <option value="dns"><option value="ssh"><option value="ftp"><option value="smb">
                    </datalist>
                </div>
                <div class="ids-form-row">
                    <label for="rule-direction">方向</label>
                    <select id="rule-direction" name="direction" class="form-control">
                        <option value="->">单向 →</option><option value="<>">双向 ↔</option>
                        <option value="=>">事务 →</option>
                    </select>
                </div>
                <div class="ids-form-row">
                    <label for="rule-source">源地址</label>
                    <input id="rule-source" name="source" type="text" class="form-control" placeholder="any、CIDR 或 $HOME_NET" maxlength="1024" required>
                </div>
                <div class="ids-form-row">
                    <label for="rule-source-port">源端口</label>
                    <input id="rule-source-port" name="sourcePort" type="text" class="form-control" placeholder="any 或端口范围" maxlength="1024" required>
                </div>
                <div class="ids-form-row">
                    <label for="rule-destination">目标地址</label>
                    <input id="rule-destination" name="destination" type="text" class="form-control" placeholder="any、CIDR 或 $EXTERNAL_NET" maxlength="1024" required>
                </div>
                <div class="ids-form-row">
                    <label for="rule-destination-port">目标端口</label>
                    <input id="rule-destination-port" name="destinationPort" type="text" class="form-control" placeholder="any 或 [80,443]" maxlength="1024" required>
                </div>
                <div class="ids-form-row">
                    <label for="rule-sid">SID</label>
                    <input id="rule-sid" name="sid" type="text" class="form-control" inputmode="numeric" pattern="[0-9]{1,10}" maxlength="10" required>
                </div>
                <div class="ids-form-row">
                    <label for="rule-rev">版本（rev）</label>
                    <input id="rule-rev" name="rev" type="text" class="form-control" inputmode="numeric" pattern="[0-9]{1,10}" maxlength="10" required>
                </div>
                <div class="ids-form-row ids-match-row">
                    <label for="rule-options">匹配条件</label>
                    <div class="ids-match-editor">
                        <div class="ids-keyword-tools">
                            <label class="sr-only" for="option-template">常用关键字</label>
                            <select id="option-template" class="form-control">
                                <option value="">选择常用关键字</option>
                                <option value="flow:to_server,established;">flow</option>
                                <option value="http.uri;">http.uri</option>
                                <option value="http.method;">http.method</option>
                                <option value="http.user_agent;">http.user_agent</option>
                                <option value="content:&quot;&quot;;">content</option>
                                <option value="pcre:&quot;//&quot;;">pcre</option>
                                <option value="nocase;">nocase</option>
                                <option value="detection_filter:track by_src,count 10,seconds 60;">detection_filter</option>
                            </select>
                            <button id="insert-option" class="btn btn-default" type="button">插入</button>
                        </div>
                        <textarea id="rule-options" name="options" class="form-control" rows="4" maxlength="8192"
                                  spellcheck="false"></textarea>
                        <span class="help-block">按匹配顺序填写 Suricata 选项，每个选项以分号结束。</span>
                        <details><summary>预览生成的规则</summary>
                            <pre id="manual-preview"></pre>
                        </details>
                    </div>
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-default" data-dismiss="modal">取消</button>
                <button id="save-manual" type="submit" class="btn btn-primary">保存规则</button>
            </div>
        </form>
    </div>
</div>
<script src="/ui/js/idscustomrules.js?v=0.2.1"></script>
