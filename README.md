# privguard

在内容离开本机之前检查隐私数据：密钥、邮箱、手机号、本机路径与地址、自己定义的敏感词、不该进仓库的文件，以及提交身份。命中只报告规则、提交、文件、行号和改法，从不打印命中的内容（文件名里命中的部分会被遮住）。

密钥检查的限制：只有格式明确的密钥（已知令牌、私钥、URL 里的账号密码、写死的密码）会拦下。“关键字后面跟一串随机字符”这类 generic-api-key 命中只是提示：`scan` 丢弃它，`check-text` 不查它。不要把通过当成“没有任何密钥”。

命令、退出码、规则和配置目录的完整说明见 [docs/design.md](docs/design.md)。

## 安装

    go install github.com/andrewrong/privguard/cmd/privguard@latest

## 配置

配置目录放在仓库之外，用 `--home` 或环境变量 `PRIVGUARD_HOME` 指定：

    config.toml          version = 1，各仓库的 [[repo]]，数据来源的 [[vault]]
    words/global.txt     每行一个敏感词，# 开头为注释
    words/<name>.txt     某个仓库专用的敏感词
    vault/key            指纹用的密钥，自动生成，请自行备份
    vault/<name>.fp      某个数据来源的指纹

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
    privguard vault refresh <名>       运行数据来源的命令，把输出的值存成指纹

钩子文件 `.git/hooks/pre-push`（需可执行）：

    #!/bin/sh
    exec privguard check-push "$@"

退出码：0 干净，1 有命中，2 工具没能完成检查（同样不放行）。

### 测试数据提醒

测试路径下的金额、股数、成本、余额超过 3 位有效数字时，`check-push` 和 `scan` 在标准错误里提醒 `文件:行号`，不改变结果。假值怎么写见 [测试数据标准](docs/test-data.md)。

### 数据指纹

给每个数据来源配一条只读命令，privguard 运行它，只保存输出值的带密钥指纹，不保存值本身。`scan`、`check-text`、`check-push` 都会拿内容比对指纹，换一种写法（千位分隔符、货币符号、连字符等）也认得出。

    [[vault]]
    name = "example"                  # 写法同仓库名，不能重复
    command = ["/path/to/export-values", "--all"]   # 参数数组，不经过 shell
    timeout_seconds = 120             # 可省，默认 120
    max_age_days = 30                 # 可省，默认 30，超过则检查时提醒

    privguard vault refresh example

命令在配置目录里运行，标准输出每行是 `类别<TAB>值`（类别用小写字母、数字、连字符，数字少于 6 个），空行忽略，上限 64 MiB。privguard 不带数据库驱动，也不碰密码：密码由来源命令自己处理（密码文件、钥匙串、环境变量等）。超时只杀掉命令本身，包装脚本请用 `exec` 启动实际程序。

成功时只打印计数（读到、收入、新增、因太短未收）。命令启动失败、非 0 退出、超时、输出超限、某行格式不对或没有可收的值时退出码为 2，指纹文件不变。命令的输出和标准错误从不转发。刷新只追加，来源里删掉的旧值仍保留指纹。

命中报为 `real-data`，只给文件和行号，不给值、类别或来源名。任何放行标记都不能放行它，私有仓库也一样；碰巧相同的数字只能改掉。检查时从不运行来源命令。

配置里的全部 `[[vault]]` 对每个仓库生效。还没刷新过（缺指纹文件）时，公开和未登记的仓库以及 `scan` 以退出码 2 拒绝，私有仓库只提醒；指纹文件或密钥损坏一律退出码 2；超过 `max_age_days` 没刷新只在标准错误提醒。

旧版 privguard 读到 `[[vault]]` 会以退出码 2 拒绝配置，先升级再添加。

### 假数据

`fake` 把一份真实 JSON 变成可以放进测试和样本的假数据：结构、字段名、类型和数组长度不变；null、true、false 和空字符串保留，其余的值全部换掉。相同的值换成相同的假值；同一个种子和同样的结构得到同样的结果。

    privguard fake --seed 1 --keep status --keep currency real.json > sample.json

`--seed` 必填；`--keep` 可重复，按字段名原样保留整个子树；文件写 `-` 表示从标准输入读。不需要配置目录。

输出前会自查：保留的内容里还含有被换掉的值，或者某个键名本身像数据（4 位以上连续数字、邮箱、IP 等）时，不输出任何 JSON，以退出码 1 报出字段路径。用法错误、读不了文件或不是合法 JSON 时退出码为 2。保留的字段由使用者自己负责，不会再扫描。普通名字（例如人名）作键名时不会被发现，需要自己检查。

## License

本项目采用 MIT 许可证，见 [LICENSE](LICENSE)。内嵌的 gitleaks 规则保留其自身的许可证（MIT，Copyright (c) 2019 Zachary Rice），见 [internal/gitleaks/gitleaks-LICENSE.txt](internal/gitleaks/gitleaks-LICENSE.txt)。
