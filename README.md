# privguard

在内容离开本机之前检查隐私数据：密钥、邮箱、手机号、本机路径与地址、自己定义的敏感词、不该进仓库的文件，以及提交身份。命中只报告规则、提交、文件、行号和改法，从不打印命中的内容（文件名里命中的部分会被遮住）。

检查（`scan`、`check-text`、`check-push`）不向外发送任何内容。会外发的只有两个命令：`review` 把没有命中规则的新增内容（连同前后几行同样没有命中的原有内容）交给你在 `[review]` 里配置的命令，私有仓库必须写明 `review = true` 才会这样做；`doctor` 会把推送地址里的 GitHub 仓库名（`owner/repo`）发给 GitHub。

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
    review/              大模型检查的进度、可疑处记录和编号用的密钥

`config.toml` 示例：

    version = 1

    [[repo]]
    name = "notes"
    path = "/path/to/notes"
    visibility = "private"

没有登记的仓库按公开仓库处理。公开仓库缺少配置或敏感词时，推送会被拒绝。

登记为 `private` 的仓库推送新的未列入文件类型时，`check-push` 只在标准错误提醒，不拦；其他文件规则和内容规则照旧。公开和未登记的仓库仍然拦下。

## 用法

    privguard scan <仓库目录>          首次公开前扫描全部历史
    privguard check-text < 文件        检查一段文字
    privguard check-push               作为 git pre-push 钩子
    privguard fake --seed 1 real.json  把真实 JSON（或 .jsonl）变成假数据，写到标准输出
    privguard fake --check <文件>...   核对假数据文件与说明文件是否一致
    privguard vault refresh <名>       运行数据来源的命令，把输出的值存成指纹
    privguard review [仓库目录]        让配置的模型命令看新增内容，报出可疑处
    privguard review dismiss <编号>    把一处可疑或“没审”记为已处理，以后不再报
    privguard install --dir <目录>     生成全局钩子，让所有仓库推送前都检查
    privguard doctor                   体检：哪些仓库的推送会被检查，哪些会被拦

让本机所有仓库的 `git push` 都先检查，见[全局钩子](#全局钩子)。只给一个仓库用时，钩子文件 `.git/hooks/pre-push`（需可执行）：

    #!/bin/sh
    exec privguard check-push "$@"

退出码：0 干净，1 有命中，2 工具没能完成检查（同样不放行）。`review` 另有 3 模型坏了，4 没看完或有没审的段落；`doctor` 的 1 是有问题，4 是只有未知。

### 全局钩子

    privguard install --dir ~/.privguard-hooks --home /path/to/config

- **安装**：在 `--dir` 里生成一组 sh 脚本，写入 privguard 程序和配置目录的绝对路径。可以重复执行，结果不变；程序或配置目录换了位置后要再执行一次。目录里有不是它生成的同名文件时退出码 2，什么都不写。
- **启用**：`install` 不改任何 git 配置，只打印命令，由你执行：`git config --global core.hooksPath '<目录>'`。
- **撤销**：执行 `install` 打印的撤销命令。原来没设过就是 `git config --global --unset core.hooksPath`，设过就是恢复原值的命令。请在启用前记下它，启用之后就查不到原值了。原来那个目录里的钩子在启用期间不运行。

启用后，每次推送先过 `check-push`，再运行仓库自己的 `pre-push`，两个都通过才放行。privguard 不在、崩溃、配置读不了时，推送会被拦下并说明原因，提交不受影响。仓库自己的其他钩子照常运行，linked worktree 也一样；例外是 `push-to-checkout`、`proc-receive`、`receive-report`、`reference-transaction`、`post-index-change`，启用期间不运行，理由和提交耗时见 [docs/design.md](docs/design.md#installed-hooks)。

管不到的情况：

- `git push --no-verify` 会跳过检查。
- 不走 git 钩子的工具不受检查。
- 仓库本地自己设了 `core.hooksPath`（有些钩子管理工具会这样做）时，全局的不生效。
- foreman 流水线把 `core.hooksPath` 设为 `/dev/null`，它另有总闸门。

### 体检

`doctor` 扫一遍本机仓库，说清哪些推送会被检查、哪些不会、哪些会被拦住。它只读，不改任何文件，也不运行来源命令；联网只为查 GitHub 上的仓库外人能不能看到。先在 `config.toml` 里写明要扫的目录，路径都必须是绝对路径：

    [doctor]
    roots = ["/path/to/projects"]
    exclude = ["/path/to/projects/third-party"]   # 可省，整个跳过

    privguard doctor

输出按仓库分条，仓库写成“第几个 root 加相对路径”，例如 `root 1: work/notes`；同一仓库的多个 worktree 合并成一条，嵌套仓库和子模块单独成条。每条里分几级：

- `problem`（问题）：推送没被检查，或者会被拒绝。例如钩子没启用、被改过、指向的程序不在，已登记仓库的提交身份不是 noreply，敏感词表为空，指纹从未刷新。
- `unknown`（未知）：读不了，查不出来；其余仓库照常检查。
- `hint`（提示）：例如仓库没有登记，指纹过期，仓库自己的某个钩子在启用期间不运行。

**GitHub 可见性**：从各仓库的全部推送地址认出 github.com 上的 `owner/repo`，不带任何令牌、cookie 或 netrc 请求 GitHub 公开 API，与配置里的公开或私有对照。其他主机不查。GitHub 仓库名因此会发给 GitHub；推送地址里的凭据不会发送，也不打印。

- 登记私有而外人能看到是 `problem`；登记公开而能看到是正常。
- 返回 404 只说明外人看不到（也可能不存在）：登记私有时算相符，但不代表已确认它是私有的；登记公开时是提示。
- 网络失败、超时、被限流、其他状态码、回答读不懂、推送地址认不出（如 ssh 别名）是 `unknown`；没登记的仓库只给提示。所以退出码 4 只表示有已登记的仓库没核实。
- 被限流后不再发请求。先查登记为私有的。不带令牌时 GitHub 每个地址每小时只给 60 次。

末行是合计，以及没有进入的目录数。邮箱、敏感词和命中的值从不打印。退出码：0 正常或只有提示，1 有问题，2 用法或配置错误，4 没有问题但有未知。

**未推送提交的预告**：有未推送提交的仓库，`doctor` 按“一次推送全部本地分支”试跑 `check-push` 的同一套判断（同样的登记、词表、指纹、`types`、放行标记和私有仓库的放宽），没有远端或从未推送过的仓库也一样。

- 每种会拦下推送的命中一行，写种类和数量；多个分支共有的提交只算一次。已登记仓库算问题，没登记的算提示。
- 只提醒不拦的（如私有仓库的新文件类型）算提示。
- 词表为空等原因使 `check-push` 无法判断时，说明推送会被拒绝。
- 单个仓库试跑出错或超过一分钟算未知，其余仓库照常检查。
- 不打印值、邮箱、词、文件名和行号。
- 只看本地的远端跟踪引用，不联网、不 fetch，很久没 fetch 时数字可能偏大。只推一个分支时结果可能略有不同；标签、游离 HEAD 上不属于任何分支的提交不试跑。

它只说推送没被检查，不说明原因是仓库本地自设了 `core.hooksPath`。旧版 privguard 读到 `[doctor]` 会拒绝整个配置，先升级再添加。细节见 [docs/design.md](docs/design.md#doctor)。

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

### 大模型检查

规则认不出人名、内部名称这类内容，`review` 让大模型补看一遍。它不影响推送，也不代替规则：模型会看错、看漏，材料里的文字也可能误导它。

    [[repo]]
    name = "notes"
    path = "/path/to/notes"
    visibility = "private"
    review = true                     # 私有仓库必须写；公开仓库可省，写 false 则不看

    [review]
    command = ["/path/to/ask-model"]  # 参数数组，不经过 shell
    timeout_seconds = 300             # 可省，默认 300，每次调用
    max_prompt_bytes = 200000         # 可省，默认 200000，每次调用
    max_calls = 10                    # 可省，默认 10，每次运行
    context_lines = 3                 # 可省，默认 3，0 到 20；0 不发上下文

    privguard review                  # 看上次之后的新增内容；第一次看整个 HEAD
    privguard review --full           # 从整个 HEAD 重新看起

看提交时，每处新增行前后各附 `context_lines` 行作参考（取自该提交里的文件），提示词里写作 `<行号>| 内容`，只对新增行报告。**上下文会让未命中规则的旧内容也发给模型。** 上下文和新增行走同一套扣留判断；它只占用新增行剩下的字节（仍不超过 `max_prompt_bytes`），放不下就少发或不发，不会增加调用次数。超出 0 到 20 是配置错误，退出码 2。

命令在空的临时目录里运行，从标准输入读提示词，只能在标准输出写一个 JSON 对象；把模型的输出转成这个格式由命令自己负责：

    {"findings":[{"block":1,"line":12,"code":"account"}]}

没有可疑时 `findings` 是空数组。`code` 只能是 person、account、amount、contact、address、internal、credential、other。

命中规则的行、敏感词表、指纹和密钥都不会发出去；发出前对来自仓库的内容（带行号的每一行、块标题里的文件名、提交号和保留字段名）再查一次，仍有命中就不发，退出码 2。privguard 自己的固定文字不在其内，敏感词正好是提示词里的英文单词也照常运行。配置了 `[[vault]]` 就必须先刷新过。费用只靠每次字节数和调用次数限制，privguard 不知道模型的价格。

提示词会写明 `fake` 生成的假值长什么样（见 [测试数据标准](docs/test-data.md)），让模型不报这些值；同一行或同一文件里的其他值照常判断。

`*.fake.json` 和 `*.fake.jsonl` 由 privguard 自己核实：用同一提交里的数据和说明文件，校验值对得上，且保留字段之外的每个值都是 `fake` 的写法、键名不像数据（null、布尔、空字符串不查）。核实通过的块，标题里注明已核实并列出保留字段名（命中规则或太长的只说有几个），请模型重点看保留字段；仍整份发送、照常接受发现。其他情况一律当普通文件，不加标注，文件内容自称是假数据不算。已知限制：有效数字不超过 3 位的数字分不出真假，会算作假值；保留字段名像数据、没写进说明文件时，该文件通常不会通过核实。

输出只有位置、固定的原因说法和编号，不抄原文，也不转述模型的话。退出码：0 看完且没有可疑，1 有可疑，2 用法、配置或 git 错误，3 模型坏了（命令启动不了，或对内置的编造材料也答不好），4 没看完或有“没审”的段落。没看完的下次接着看；过大的文件和过长的行只报一次，请自己看。

回答不好（非 0 退出、超时、输出过大、不是要求的 JSON，或指向不存在的块、行、代码）时：

- 回答里有效的发现照样保存，但这一批不算看过。
- 命令启动不了：立即退出码 3，位置不动。
- 否则每次运行最多一次，先发一段内置的编造材料验证模型（不计入 `max_calls`）。它也答不好就退出码 3，位置不动，什么都不跳过。
- 模型是好的：把这一批对半拆开再问，最多拆 3 次（到 1/8），这些调用计入 `max_calls`；拆开的小段不带上下文。拆到哪一级存在状态文件里，次数用完下次接着，`max_calls = 1` 也能向前推进。
- 到最小仍答不好（或只剩一行）的一小段记为“没审”，继续看后面的。以后每次运行都报出文件和起止行（退出码 4；有可疑时仍是 1），再跑也不会变：人工看过后用 `review dismiss <编号>` 去掉。状态文件只存编号、文件、起止行、提交和原因种类，不存原文。

模型在一次运行中途才坏掉时，可能有本可以看的段落被记为“没审”。

可疑处每次运行都会再报，直到那一行不在 HEAD 的该文件里；这时移出，并提示一次历史里仍有。看过、不需要再报的可疑处，在仓库目录里按编号记为已处理：

    privguard review dismiss <编号>...

之后同一文件里同样内容的行再被模型指出（包括 `--full` 重看）也不打印、不影响退出码；行移动了位置仍算同一处，内容改了就是新的一处。编号有一个不存在时退出码 2，一条都不改；重复 dismiss 视为成功。状态里只存编号，不存原文。

请备份 `review/key`：有可疑处或“没审”记录（未处理或已处理）而密钥丢失时，`review` 以退出码 2 拒绝。

状态文件版本号仍是 1，旧文件照常读取；没有“没审”段落和拆分进度时不写新字段。旧版 privguard 会把含新字段的状态文件当作损坏，先升级。

### 假数据

`fake` 把一份真实 JSON 变成可以放进测试和样本的假数据：结构、字段名、类型和数组长度不变；null、true、false 和空字符串保留，其余的值全部换掉。相同的值换成相同的假值；同一个种子和同样的结构得到同样的结果。

    privguard fake --seed 1 --keep status --keep currency real.json > sample.json

`--seed` 必填；`--keep` 可重复，按字段名原样保留整个子树；文件写 `-` 表示从标准输入读。不需要配置目录。

输出前会自查：保留的内容里还含有被换掉的值，或者某个键名本身像数据（4 位以上连续数字、邮箱、IP 等）时，不输出任何 JSON，以退出码 1 报出字段路径。用法错误、读不了文件或不是合法 JSON 时退出码为 2。保留的字段由使用者自己负责，不会再扫描。普通名字（例如人名）作键名时不会被发现，需要自己检查。

JSONL（一行一个 JSON 值）也能直接处理：文件名以 `.jsonl` 结尾时自动识别，从标准输入读要加 `--jsonl`。整个文件算一份文档：相同的值在不同行换成相同的假值，`--keep` 和自查跨全部行，任一行有问题就整份不输出。输出的行数和次序不变，每行紧凑输出，空行原样保留。某一行不是合法 JSON 时退出码 2 并报出行号；自查结果带行号和字段路径，不带值。总大小上限仍是 16 MiB。不支持 CSV。

用 `--out` 写文件时，旁边会多一个说明文件：

    privguard fake --seed 1 --keep status --out sample.fake.json real.json
    privguard fake --check sample.fake.json

这会写出 `sample.fake.json` 和 `sample.fake.meta.json`（文件名必须以 `.fake.json` 结尾，JSONL 则以 `.fake.jsonl` 结尾，否则退出码 2）。`<名>.fake.jsonl` 的说明文件同样是 `<名>.fake.meta.json`，所以同名的 `.fake.json` 与 `.fake.jsonl` 不能并存：`--out` 拒绝写入，`--check` 和提醒会指出。说明文件记录格式版本、生成者 `privguard fake`、`--keep` 保留的字段名（名字本身像数据时只记个数）和数据文件的 sha256，不含种子、输入路径和任何值。自查不通过时两个文件都不写；目标已存在且两个文件对不上（或缺一个）时退出码 2，不改动它们。

`fake --check` 全部一致时退出码 0；有文件被改过、缺数据文件或缺说明文件、说明文件读不懂时退出码 1 并指出文件名。`check-push`（本次推送涉及的文件）和 `scan`（HEAD）遇到对不上或缺说明的 `*.fake.json`、`*.fake.jsonl` 只在标准错误里提醒，不改变结果。

说明文件不是通行证：任何规则都不看它，假数据照样过全部检查。核对只能发现无意的改动，防不了有人把两个文件一起改；格式化工具改动了字节也会报。

## License

本项目采用 MIT 许可证，见 [LICENSE](LICENSE)。内嵌的 gitleaks 规则保留其自身的许可证（MIT，Copyright (c) 2019 Zachary Rice），见 [internal/gitleaks/gitleaks-LICENSE.txt](internal/gitleaks/gitleaks-LICENSE.txt)。
