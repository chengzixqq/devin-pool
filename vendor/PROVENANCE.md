# Magpie 协议编解码器

`magpie-devin/index.mjs` 取自源码包随附的 `@jackqjz/magpie-devin`，版本 `0.1.37-jackqjz.2`。上游基线为 [jackqjz/magpie-devin 的固定提交](https://github.com/jackqjz/magpie-devin/commit/bb36b9aa1ec94fcedab32f8d6f3662abe556d398)。原作者的 [MIT 许可](magpie-devin/LICENSE) 和[维护者说明](magpie-devin/NOTICE.md) 随源码保留。

网关版本保留 Connect/Protobuf、模型目录解析、流式输出、工具调用和已签名续聊状态的协议处理代码，凭据由运行时显式传入。原源码包对上游的修订包括保留 HTTP `Retry-After`、拒绝推理请求重定向、检查 Connect 结束帧、映射权限与编码错误，以及使用上游返回的 token 计数。

本仓库的协议回归测试位于 `test/adapter.test.mjs`，使用本机 HTTP 服务生成回包。
