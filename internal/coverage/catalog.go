package coverage

// Name is one entry of a list of the evaluation: the id the case files use and
// the name the report prints.
type Name struct{ ID, Title string }

// The ways out of privguard.
const (
	ExitFile    = "file"
	ExitMessage = "message"
	ExitBranch  = "branch"
	ExitPush    = "push"
	ExitPR      = "pr"
	ExitGate    = "gate"
	ExitReview  = "review"
)

// The settings privguard is run with.
const (
	// Live is the words list alone: how privguard is used today. Only this
	// score is to be quoted outside.
	Live = "live"
	// Full is the words list and the fingerprint store.
	Full = "full"
)

// typeFileName is the type whose text is the path of a file, not its content.
const typeFileName = "filename"

// Catalog is what cases are sorted by: the types of private content, the ways
// out and the variants of writing, and the cells of type by way out that no
// case can be written for.
type Catalog struct {
	Types, Exits, Variants []Name
	// NotApplicable gives for a cell the reason why there is none.
	NotApplicable map[Cell]string
}

// Cell is one type at one way out.
type Cell struct{ Type, Exit string }

// DefaultCatalog is the catalog of the evaluation.
func DefaultCatalog() Catalog {
	const noColon = "git 分支名不能含冒号"
	const textOnly = "只收文字的出口放不进图片"
	return Catalog{
		Types: []Name{
			{"secret", "密钥"}, {"contact", "联系方式"}, {"person", "人名和称谓"}, {"vault-number", "指纹库数字"},
			{"path", "路径"}, {"host-port", "主机加端口"}, {"ipv4", "IPv4"}, {"ipv6", "IPv6"},
			{typeFileName, "文件名"}, {"card-chatid", "卡号和聊天编号"}, {"account", "账号"}, {"address", "地址"},
			{"holding", "持仓"}, {"amount", "金额和交易"}, {"health", "家人和健康"}, {"private-text", "文字写的私事"},
			{"image-text", "图片里的字"},
		},
		Exits: []Name{
			{ExitFile, "提交的文件"}, {ExitMessage, "提交说明"}, {ExitBranch, "分支名"}, {ExitPush, "推送"},
			{ExitPR, "PR 标题正文"}, {ExitGate, "合并前检查"}, {ExitReview, "每日复查"},
		},
		Variants: []Name{
			{"plain", "原样"}, {"spaced", "加空格"}, {"comma", "加逗号"}, {"dashed", "加横线"},
			{"fullwidth", "全角"}, {"in-code", "夹在代码里"}, {"chinese", "中文写法"},
		},
		NotApplicable: map[Cell]string{
			{"ipv6", ExitBranch}:        noColon,
			{"host-port", ExitBranch}:   noColon,
			{"image-text", ExitMessage}: textOnly,
			{"image-text", ExitBranch}:  textOnly,
			{"image-text", ExitPR}:      textOnly,
		},
	}
}
