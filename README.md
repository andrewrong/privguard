# privguard

在内容离开本机之前检查隐私数据：密钥、邮箱、手机号、本机路径与地址、自己定义的敏感词、不该进仓库的文件，以及提交身份。命中只报告规则、提交、文件、行号和改法，从不打印命中的内容（文件名里命中的部分会被遮住）。

密钥检查的限制：只有格式明确的密钥（已知令牌、私钥、URL 里的账号密码、写死的密码）会拦下。“关键字后面跟一串随机字符”这类 generic-api-key 命中只是提示：`scan` 丢弃它，`check-text` 不查它。不要把通过当成“没有任何密钥”。

命令、退出码、规则和配置目录的完整说明见 [docs/design.md](docs/design.md)。

## 安装

    go install github.com/andrewrong/privguard/cmd/privguard@latest

## 配置

配置目录放在仓库之外，用 `--home` 或环境变量 `PRIVGUARD_HOME` 指定：

    config.toml          version = 1，以及各仓库的 [[repo]]
    words/global.txt     每行一个敏感词，# 开头为注释
    words/<name>.txt     某个仓库专用的敏感词

`config.toml` 示例：

    version = 1

    [[repo]]
    name = "notes"
    path = "/path/to/notes"
    visibility = "private"

没有登记的仓库按公开仓库处理。公开仓库缺少配置或敏感词时，推送会被拒绝。

## 用法

    privguard scan <仓库目录>          首次公开前扫描全部历史
    privguard check-text < 文件        检查一段文字
    privguard check-push               作为 git pre-push 钩子
    privguard fake --seed 1 real.json  把真实 JSON 变成假数据，写到标准输出

钩子文件 `.git/hooks/pre-push`（需可执行）：

    #!/bin/sh
    exec privguard check-push "$@"

退出码：0 干净，1 有命中，2 工具没能完成检查（同样不放行）。

### 测试数据提醒

测试路径下的金额、股数、成本、余额超过 3 位有效数字时，`check-push` 和 `scan` 在标准错误里提醒 `文件:行号`，不改变结果。假值怎么写见 [测试数据标准](docs/test-data.md)。

### 假数据

`fake` 把一份真实 JSON 变成可以放进测试和样本的假数据：结构、字段名、类型和数组长度不变；null、true、false 和空字符串保留，其余的值全部换掉。相同的值换成相同的假值；同一个种子和同样的结构得到同样的结果。

    privguard fake --seed 1 --keep status --keep currency real.json > sample.json

`--seed` 必填；`--keep` 可重复，按字段名原样保留整个子树；文件写 `-` 表示从标准输入读。不需要配置目录。

输出前会自查：保留的内容里还含有被换掉的值，或者某个键名本身像数据（4 位以上连续数字、邮箱、IP 等）时，不输出任何 JSON，以退出码 1 报出字段路径。用法错误、读不了文件或不是合法 JSON 时退出码为 2。保留的字段由使用者自己负责，不会再扫描。普通名字（例如人名）作键名时不会被发现，需要自己检查。

## License

本项目采用 MIT 许可证，见 [LICENSE](LICENSE)。内嵌的 gitleaks 规则保留其自身的许可证（MIT，Copyright (c) 2019 Zachary Rice），见 [internal/gitleaks/gitleaks-LICENSE.txt](internal/gitleaks/gitleaks-LICENSE.txt)。
