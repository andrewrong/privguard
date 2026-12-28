# privguard

在内容离开本机之前检查隐私数据：密钥、邮箱、手机号、本机路径与地址、自己定义的敏感词、不该进仓库的文件，以及提交身份。命中只报告规则、提交、文件、行号和改法，从不打印命中的内容（文件名里命中的部分会被遮住）。

检查（`scan`、`check-text`、`check-push`）不向外发送任何内容。会外发的只有两个命令：`review` 把没有命中规则的新增内容（连同前后几行同样没有命中的原有内容）交给你在 `[review]` 里配置的命令，私有仓库必须写明 `review = true` 才会这样做；`doctor` 会把推送地址里的 GitHub 仓库名（`owner/repo`）发给 GitHub。

密钥检查的限制：只有格式明确的密钥（已知令牌、私钥、URL 里的账号密码、写死的密码）会拦下。“关键字后面跟一串随机字符”这类 generic-api-key 命中只是提示：`scan` 丢弃它，`check-text` 不查它。不要把通过当成“没有任何密钥”。

命令、退出码、规则和配置目录的完整说明见 [docs/design.md](docs/design.md)。1.x 各版本之间哪些不会变（命令、退出码、配置、文件格式、Go 公开 API）、哪些不作承诺，见 [docs/compatibility.md](docs/compatibility.md)。

## 安装

需要 Go 1.27 和类 Unix 系统（不支持 Windows）。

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

键名区分大小写，写错大小写按未知键拒绝。以下值同样以退出码 2 拒绝，只指出是哪个键、不打印值：

- `path` 不是绝对路径。以 `~/` 开头的仍接受，但 `~` 不会展开，匹配不到任何仓库，请写完整路径。绝对路径指向的目录不存在时接受（磁盘可能没挂上），`doctor` 给一条提示。
- `[[repo.approved_image]]` 缺 `path` 或为空，`sha256` 不是 64 位小写十六进制。
- `types` 里有空串、`.`、`..`，含 `/`、`\`、`*`、`?` 或控制字符，或首尾有空格的项。

没有登记的仓库按公开仓库处理。公开仓库缺少配置或敏感词时，推送会被拒绝。

登记为 `private` 的仓库推送新的未列入文件类型时，`check-push` 只在标准错误提醒，不拦；其他文件规则和内容规则照旧。公开和未登记的仓库仍然拦下。

## 用法

    privguard scan <仓库目录>          首次公开前扫描全部历史
    privguard check-text < 文件        检查一段文字
    privguard check-push               作为 git pre-push 钩子
    privguard fake --seed 1 real.json  把真实 JSON（或 .jsonl）变成假数据，写到标准输出
    privguard fake --text --seed 1 app.log  只换掉日志等纯文本里认得出的数据
    privguard fake --check <文件>...   核对假数据文件与说明文件是否一致
    privguard vault refresh <名>       运行数据来源的命令，把输出的值存成指纹
    privguard review [仓库目录]        让配置的模型命令看新增内容，报出可疑处
    privguard review dismiss <编号>    把一处可疑或“没审”记为已处理，以后不再报
    privguard install --dir <目录>     生成全局钩子，让所有仓库推送前都检查
    privguard doctor                   体检：哪些仓库的推送会被检查，哪些会被拦

让本机所有仓库的 `git push` 都先检查，见[全局钩子](#全局钩子)。只给一个仓库用时，钩子文件 `.git/hooks/pre-push`（需可执行）：

    #!/bin/sh
    exec privguard check-push "$@"

退出码：0 干净，1 有命中，2 工具没能完成检查（同样不放行）。`review` 另有 3 模型坏了，4 没看完或有没审的段落；`doctor` 的 1 是有问题，4 是没有问题但有事情没能查清。

### 全局钩子

    privguard install --dir ~/.privguard-hooks --home /path/to/config

- **安装**：在 `--dir` 里生成一组 sh 脚本，写入 privguard 程序和配置目录的绝对路径。可以重复执行，结果不变；程序或配置目录换了位置后要再执行一次。目录里有不是它生成的同名文件时退出码 2，什么都不写。
- **启用**：`install` 不改任何 git 配置，只打印命令，由你执行：`git config --global core.hooksPath '<目录>'`。
- **撤销**：执行 `install` 打印的撤销命令。原来没设过就是 `git config --global --unset core.hooksPath`，设过就是恢复原值的命令。请在启用前记下它，启用之后就查不到原值了。原来那个目录里的钩子在启用期间不运行。

启用后，每次推送先过 `check-push`，再运行仓库自己的 `pre-push`，两个都通过才放行。privguard 不在、崩溃、配置读不了时，推送会被拦下并说明原因，提交不受影响。仓库自己的其他钩子照常运行，linked worktree 也一样；例外是 `push-to-checkout`、`proc-receive`、`receive-report`、`reference-transaction`、`post-index-change`，启用期间不运行，理由和提交耗时见 [docs/design.md](docs/design.md#installed-hooks)。

`pre-push` 被删或失去执行权限时，推送不会被检查。这时每次提交（`pre-commit` 和 `post-commit`，可能出现两行）会在 stderr 用英文警告并提示运行 `privguard doctor`；提交本身和仓库自己钩子的结果不受影响。升级后要重新运行一次 `install`，旧脚本不会自己更新。

用 [pre-commit](https://pre-commit.com) 工具时：

- 已经装好的钩子照常经转发运行。
- 全局 `core.hooksPath` 设着时 `pre-commit install` 会拒绝运行。新装时在仓库里执行下面这条，它只对这一条命令生效，钩子装进仓库自己的 `.git/hooks`，全局设置不变。不要按它的提示去掉全局 `core.hooksPath`。

      GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0= pre-commit install

- 还原：`pre-commit uninstall`，加不加同样的前缀都可以。

管不到的情况：

- `git push --no-verify` 会跳过检查。
- 不走 git 钩子的工具不受检查。
- 仓库本地自己设了 `core.hooksPath`（有些钩子管理工具会这样做）时，全局的不生效。
- 整个钩子目录被删时，git 不运行任何钩子，也不提示，工具无法自己拦下；只有 `doctor` 能发现，应当定期运行。
- foreman 流水线把 `core.hooksPath` 设为 `/dev/null`，它另有总闸门。

### 体检

`doctor` 扫一遍本机仓库，说清哪些推送会被检查、哪些不会、哪些会被拦住。它只读，不改任何文件，也不运行来源命令；联网只为查 GitHub 上的仓库外人能不能看到。先在 `config.toml` 里写明要扫的目录，路径都必须是绝对路径：

    [doctor]
    roots = ["/path/to/projects"]
    exclude = ["/path/to/projects/third-party"]   # 可省，整个跳过

    privguard doctor

输出按仓库分条，仓库写成“第几个 root 加相对路径”，例如 `root 1: work/notes`；同一仓库的多个 worktree 合并成一条，嵌套仓库和子模块单独成条。每条里分几级：

- `problem`（问题）：推送没被检查或会被拒绝，或者生成的钩子不会运行。例如钩子没启用、被改过、指向的程序不在，已登记仓库的提交身份不是 noreply，敏感词表为空，指纹从未刷新。
- `unknown`（未知）：读不了，查不出来；其余仓库照常检查。
- `hint`（提示）：例如仓库没有登记，指纹过期，仓库自己的某个钩子在启用期间不运行。

**没有保护**：推送根本不经过 `check-push` 时，这一条以 `NOT PROTECTED: ` 开头，后面是原因，`fix: ` 之后是改法，末行给出没有保护的仓库数。

- 生效的钩子目录里没有 `pre-push`（目录不存在或是 `/dev/null` 也算）、没有执行权限，或者不是 `install` 写的。
- 原因是仓库或某个工作树自己设了 `core.hooksPath` 时，会写明是 repository 还是 worktree 设置盖过了全局设置，用 `git config --show-origin core.hooksPath` 查看；路径本身不打印。
- privguard 程序或配置目录丢失时推送会被全部拒绝，不算没有保护。
- 生成的 `pre-push` 被改过或是别的版本时，`doctor` 不判断改动是否有害，只提示可能没有保护，重新运行 `install` 可修复。
- 其他生成的钩子缺失或没有执行权限时报问题并点出钩子名，仓库自己的同名钩子不会运行。
- `roots` 下没有任何仓库时，仍按同样规则检查全局 `core.hooksPath` 指向的目录。

**GitHub 可见性**：从各仓库的全部推送地址认出 github.com 上的 `owner/repo`，不带任何令牌、cookie 或 netrc 请求 GitHub 公开 API，与配置里的公开或私有对照。其他主机不查。GitHub 仓库名因此会发给 GitHub；推送地址里的凭据不会发送，也不打印。

- 登记私有而外人能看到是 `problem`；登记公开而能看到是正常。
- 返回 404 只说明外人看不到（也可能不存在）：登记私有时算相符，但不代表已确认它是私有的；登记公开时是提示。
- 网络失败、超时、被限流、其他状态码、回答读不懂、推送地址认不出（如 ssh 别名）是 `unknown`；没登记的仓库只给提示，不影响退出码。
- 被限流后不再发请求。先查登记为私有的。不带令牌时 GitHub 每个地址每小时只给 60 次。

末行是合计，以及没有进入的目录数。邮箱、敏感词和命中的值从不打印。退出码：0 正常或只有提示，1 有问题，2 用法或配置错误，4 没有问题但有事情没能查清。

**未推送提交的预告**：有未推送提交的仓库，`doctor` 按“一次推送全部本地分支”试跑 `check-push` 的同一套判断（同样的登记、词表、指纹、`types`、放行标记和私有仓库的放宽），没有远端或从未推送过的仓库也一样。

- 每种会拦下推送的命中一行，写种类和数量；多个分支共有的提交只算一次。已登记仓库算问题，没登记的算提示。
- 只提醒不拦的（如私有仓库的新文件类型）算提示。
- 词表为空等原因使 `check-push` 无法判断时，说明推送会被拒绝。
- 单个仓库试跑出错或超过一分钟算未知，其余仓库照常检查。
- 不打印值、邮箱、词、文件名和行号。
- 只看本地的远端跟踪引用，不联网、不 fetch，很久没 fetch 时数字可能偏大。只推一个分支时结果可能略有不同；标签、游离 HEAD 上不属于任何分支的提交不试跑。

旧版 privguard 读到 `[doctor]` 会拒绝整个配置，先升级再添加。细节见 [docs/design.md](docs/design.md#doctor)。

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

`*.fake.json` 和 `*.fake.jsonl` 由 privguard 自己核实：用同一提交里的数据和说明文件，校验值对得上，且 `fake.Check`（用说明文件里的保留字段和内置规则）通过。核实通过的块，标题里注明已核实并列出保留字段名（命中规则或太长的只说有几个），请模型重点看保留字段；仍整份发送、照常接受发现。其他情况一律当普通文件，不加标注，文件内容自称是假数据不算。已知限制：有效数字不超过 3 位、写法与假值相同的数字分不出真假，会算作假值；保留字段名像数据、没写进说明文件时，该文件通常不会通过核实。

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

`fake` 把一份真实 JSON 变成可以放进测试和样本的假数据：结构、字段名、类型和数组长度不变；null、true、false、空字符串和数字 0（编号字段除外，密码字段里写成字符串的 0 也除外；保留类型，不保留正负号）保留，其余的值全部换掉。相同的值换成相同的假值；同一个种子和同样的结构得到同样的结果。

    privguard fake --seed 1 --keep status --keep currency real.json > sample.json

`--seed` 必填；`--keep` 可重复，按字段名原样保留整个子树；文件写 `-` 表示从标准输入读。不需要配置目录（`--text` 可选用）。

输出前会自查：保留的内容里还含有被换掉的值，或者某个键名本身像数据（4 位以上连续数字、邮箱、IP 等）时，不输出任何 JSON，以退出码 1 报出字段路径。用法错误、读不了文件或不是合法 JSON 时退出码为 2。保留的字段由使用者自己负责，不会再扫描。普通名字（例如人名）作键名时不会被发现，需要自己检查。

JSONL（一行一个 JSON 值）也能直接处理：文件名以 `.jsonl` 结尾时自动识别，从标准输入读要加 `--jsonl`。整个文件算一份文档：相同的值在不同行换成相同的假值，`--keep` 和自查跨全部行，任一行有问题就整份不输出。输出的行数和次序不变，每行紧凑输出，空行原样保留。某一行不是合法 JSON 时退出码 2 并报出行号；自查结果带行号和字段路径，不带值。总大小上限仍是 16 MiB。不支持 CSV。

用 `--out` 写文件时，旁边会多一个说明文件：

    privguard fake --seed 1 --keep status --out sample.fake.json real.json
    privguard fake --check sample.fake.json

这会写出 `sample.fake.json` 和 `sample.fake.meta.json`（文件名必须以 `.fake.json` 结尾，JSONL 则以 `.fake.jsonl` 结尾，否则退出码 2）。`<名>.fake.jsonl` 的说明文件同样是 `<名>.fake.meta.json`，所以同名的 `.fake.json` 与 `.fake.jsonl` 不能并存：`--out` 拒绝写入，`--check` 和提醒会指出。说明文件记录格式版本、生成者 `privguard fake`、`--keep` 保留的字段名（名字本身像数据时只记个数）和数据文件的 sha256，不含种子、输入路径和任何值。自查不通过时两个文件都不写；目标已存在且两个文件对不上（或缺一个）时退出码 2，不改动它们。

`fake --check` 全部一致时退出码 0；有文件被改过、缺数据文件或缺说明文件、说明文件读不懂时退出码 1 并指出文件名。`check-push`（本次推送涉及的文件）和 `scan`（HEAD）遇到对不上或缺说明的 `*.fake.json`、`*.fake.jsonl` 只在标准错误里提醒，不改变结果。

说明文件不是通行证：任何规则都不看它，假数据照样过全部检查。核对只能发现无意的改动，防不了有人把两个文件一起改；格式化工具改动了字节也会报。

#### 纯文本（日志等）

    privguard fake --text --seed 1 app.log > sample.txt

只在原位换掉认得出的数据，其他文字、空白、换行和行数一个字节都不变：日期和时间（保留原写法）、IPv4 和 IPv6、邮箱、网址、域名、手机号、UUID、至少 8 位且同时含字母和数字的十六进制串、超过 3 位有效数字的数字。同一个值换成同一个假值，同一个种子的结果相同。假值的写法见[测试数据标准](docs/test-data.md)。

**认不出人名、公司名、项目名等普通文字。** 这些要靠词表或人工看，不能因为换过就当作可以公开。给了 `--home` 或 `PRIVGUARD_HOME` 时，结果会再过一遍那里的词表和指纹；没给时只用内置规则。

3 位以内有效数字的数、三段以上的版本号、文件名（其中的日期和长数字除外）、夹在单词里的短数字（如 `ISO8601`）原样保留，因为纯文本分不出它们是不是数据；两段的版本号（如 `22.04`）会当成小数换掉。紧贴整数的 `+` 会一起去掉，否则假编号会被认成国际电话号码。

输出前会自查：结果里还有被换掉的原值、仍命中规则或词表，或者原文在网址之外含有密钥时，不输出任何内容，以退出码 1 报出行号和种类，不报值。不能与 `--jsonl`、`--keep`、`--out` 同用；输入须是 UTF-8，上限仍是 16 MiB。

`fake.Text` 和 `fake.CheckText` 给 Go 程序用同一套识别：`CheckText` 不需要原文，文中认出的每个数据都必须是假写法，并过 `Options.Scanner`；不通过返回 `*fake.Refusal`，只有行号和种类。它同样看不见认不出的人名等文字。

#### 在其他 Go 程序里检查样本

说明文件里的校验值谁都能重算，所以自动闸门要看值本身：

    err := fake.Check(data, fake.Options{Keep: []string{"status"}, JSONL: false, Scanner: scanner})

`Check` 不需要原始输入。保留字段之外的每个值都必须是 `fake` 的确切写法（null、布尔、空字符串、数字 0 直接通过），键名不能像数据；`Scanner` 可选，是调用者用词表和指纹配置的 `*privguard.Scanner`（不给时用内置规则），整份内容和每个保留值都要过它，放行标记一律不认。`Seed` 不使用。

`Check` 对保留值比命令行的 `--keep` 严：`--keep` 给人用，原样保留、不扫描；`Check` 只接受 null、布尔和匹配 `^[A-Za-z_]{1,24}$` 的字符串（对象和数组逐个叶子判断），所以用 `--keep` 生成的样本可能不通过。

不通过时返回 `*fake.Refusal`，只列字段路径（JSONL 带行号），最多 20 条，不含任何值；语法错误等是普通错误。`Check` 证明的是写法，不是来源：写法与假值相同的 3 位以内有效数字的真实金额、单个英文单词的人名（保留字段或键名里）会通过，所以样本仍应由 `fake` 生成。

## License

本项目采用 MIT 许可证，见 [LICENSE](LICENSE)。内嵌的 gitleaks 规则保留其自身的许可证（MIT，Copyright (c) 2019 Zachary Rice），见 [internal/gitleaks/gitleaks-LICENSE.txt](internal/gitleaks/gitleaks-LICENSE.txt)。
