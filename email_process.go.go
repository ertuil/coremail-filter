
package main

import (
	"bytes"
	"flag"
	"fmt"
	"log/slog"
	"net/mail"
	"os"
	"os/exec"
	"path"
	"regexp"
	// "strconv"
	"strings"
	"time"
	// "unicode"
	// "unicode/utf8"
	"github.com/hpcloud/tail"
	"github.com/jhillyerd/enmime"
	"gopkg.in/yaml.v3"
	"github.com/texttheater/golang-levenshtein/levenshtein"
)

type CheckProto struct {
	Action string `yaml:"action"`
	Rules  []struct {
		Field  string `yaml:"field"`
		Filter string `yaml:"filter"`
	} `yaml:"rules"`
}

type ConfigProto struct {
	Brief_Black_Filter []string              `yaml:"brief_black_filter"`
	Brief_White_Filter []string              `yaml:"brief_white_filter"`
	Full_Checker       map[string]CheckProto `yaml:"full_checker"`
}

type SPAMLevel int
//将SPAMLevel转换为字符串
func (sl SPAMLevel) String() string {
	switch sl {
	case SPAM_TRUST:
		return "TRUST"
	case SPAM_UNDETERMINED:
		return "UNDETERMINED"
	case SPAM_LOG:
		return "LOG"
	case SPAM_TRASH:
		return "TRASH"
	case SPAM_DROP:
		return "DROP"
	default:
		return "UNKNOWN"
	}
}

type EmailBrief struct {
	From    string
	To      string
	Subject string
	MID     string
	Brief   string

	matchedRule string // 匹配到的规则
}

func (brief EmailBrief) String() string {// 打印EmailBrief信息
	return fmt.Sprintf("<From: %s, To: %s, Subject: %s, MID: %s>", brief.From, brief.To, brief.Subject, brief.MID)
}

type EmailFull struct {// 完整邮件结构
	Date       time.Time //////// 邮件发送时间
	Mid        string
	Subject    string
	From       []*mail.Address
	To         []*mail.Address
	FromName   []string
	ToName     []string
	Body       string
	Attachment []string
	raw        *enmime.Envelope
}

func (email EmailFull) String() string {// 打印EmailFull信息
	body_brief := email.Body[:min(len(email.Body), 100)]
	if len(body_brief) < len(email.Body) {
		body_brief += "..."
	}
	var from_list []string
	for _, from_a := range email.From {// 打印From信息：名字 <邮箱地址>
		f := from_a.Name + " <" + from_a.Address + ">"
		from_list = append(from_list, f)
	}

	var to_list []string
	for _, to_a := range email.To {// 打印To信息：名字 <邮箱地址>
		t := to_a.Name + " <" + to_a.Address + ">"
		to_list = append(to_list, t)
	}

	return fmt.Sprintf("<Mid: %v, From: %v, To: %v, Subject: %v, Date: %v, Body: %v>", email.Mid, from_list, to_list, email.Subject, email.Date, body_brief)
}

const (// 日志基本过滤条件
	LOG_BASIC_FILTER_1 = "channel=local"// 本地邮件
	LOG_BASIC_FILTER_2 = "state=sent"	// 已发送的邮件
	LOG_BASIC_FILTER_3 = "folder=Bulk"// 过滤掉Bulk文件夹的邮件：垃圾邮件文件夹

	SPAM_TRUST        SPAMLevel = 0
	SPAM_UNDETERMINED SPAMLevel = 10
	SPAM_LOG          SPAMLevel = 20
	SPAM_TRASH        SPAMLevel = 30
	SPAM_DROP         SPAMLevel = 40

	FULL_EMAIL_BODY_CHECK_RANGE = 65535// 完整邮件检查的范围
)

var (
	input_file      = flag.String("input", "/home/coremail/logs/deliveragent.log", "coremail log file path")
	conf_file       = flag.String("conf", "config.yaml", "filter config file path")
	log_file        = flag.String("log", "", "output log file, default: Stdout")
	action_log_file = flag.String("action_log", "", "action log")
	backup_dir      = flag.String("backup", "/log/coremail-filter", "backup dir，备份eml的目录")
	bin_dir         = flag.String("bin", "/home/coremail/bin/userutil", "coremail userutil path")//通过/home/coremail/bin/userutil --dump-msg to mid命令获取邮件的eml文件
	try_run         = flag.Bool("try", false, "try run mode (只打印SPAM邮件，不送到垃圾箱)")
	debug_flag      = flag.Bool("debug", false, "debug mode")
	config          = ConfigProto{}

	action_slog *os.File

	regexMap = map[string]*regexp.Regexp{}
)

// 读取过滤配置文件，将规则保存在regexMap中
func read_config() (err error) {
	content_b, err := os.ReadFile(*conf_file)
	if err != nil {
		return err
	}

	err = yaml.Unmarshal(content_b, &config)//将config.yaml的内容解析到config结构体中
	if err != nil {
		return err
	}

	// 初始化初筛黑名单
	for _, v := range config.Brief_Black_Filter {
		if strings.HasPrefix(v, "~ ") || strings.HasPrefix(v, "~!") {//正则表达式类型
			regex_str := strings.TrimPrefix(v, "~ ")
			regex_str = strings.TrimPrefix(regex_str, "~! ")
			// regex_str = strconv.QuoteToASCII(regex_str)

			// regex_str = re3.ReplaceAllString(regex_str, "\\x{$1}")
			// fmt.Println(regex_str)
			regex_c, err := regexp.Compile(regex_str)
			if err != nil {
				slog.Error("regex compile error", "error", err, "regex", regex_str)
				os.Exit(1)
			}
			regexMap[v] = regex_c
		}
	}

	// 初始化初筛白名单
	for _, v := range config.Brief_White_Filter {
		if strings.HasPrefix(v, "~ ") || strings.HasPrefix(v, "~!") {
			regex_str := strings.TrimPrefix(v, "~ ")
			regex_str = strings.TrimPrefix(regex_str, "~! ")
			// regex_str = strconv.QuoteToASCII(regex_str)

			// regex_str = re3.ReplaceAllString(regex_str, "\\x{$1}")
			// fmt.Println(regex_str)
			regex_c, err := regexp.Compile(regex_str)
			if err != nil {
				slog.Error("regex compile error", "error", err, "regex", regex_str)
				os.Exit(1)
			}
			regexMap[v] = regex_c
		}
	}

	// 初始化完整邮件检查规则
	for _, c := range config.Full_Checker {
		if c.Action != "LOG" && c.Action != "DROP" && c.Action != "TRUST" && c.Action != "TRASH" {
			slog.Error("invalid action, must be one of 'LOG', 'DROP', and 'TRUST'", "action", c.Action)
			os.Exit(1)
		}
		for _, r := range c.Rules {

			if strings.HasPrefix(r.Filter, "~ ") || strings.HasPrefix(r.Filter, "~!") {
				regex_str := strings.TrimPrefix(r.Filter, "~ ")
				regex_str = strings.TrimPrefix(regex_str, "~! ")
				// regex_str = strconv.QuoteToASCII(regex_str)

				// regex_str = re3.ReplaceAllString(regex_str, "\\x{$1}")
				// fmt.Println(regex_str)
				regex_c, err := regexp.Compile(regex_str)
				if err != nil {
					slog.Error("regex compile error", "error", err, "regex", regex_str)
					os.Exit(1)
				}
				regexMap[r.Filter] = regex_c
			}
		}
	}

	return nil
}

func serve() {
	tail_config := tail.Config{
		ReOpen:    true,                                 // 重新打开
		Follow:    true,                                 // 是否跟随, 当文件有新内容追加时，会继续读取新内容
		Location:  &tail.SeekInfo{Offset: 0, Whence: 2}, // 从文件的哪个地方开始读; 从文件末尾开始读取（Whence: 2表示从文件末尾开始）
		MustExist: true,                                 // 文件不存在不报错
		Poll:      true,								 // 是否轮询，即不使用notify机制，而是每隔一段时间检查文件是否有变化
	}

	tails, err := tail.TailFile(*input_file, tail_config) 	//使用tail.TailFile(*input_file, tail_config)函数监控指定的邮件日志文件（*input_file是通过命令行参数指定的文件路径）。
	if err != nil {
		slog.Error("tail file error", "error", err)
		os.Exit(1)
	}

	var (
		line *tail.Line
		ok   bool
	)
	for {
		line, ok = <-tails.Lines	//从监控的文件中读取一行日志内容。<-tails.Lines是一个通道，用于接收文件的每一行内容。ok是一个bool变量，用于判断是否读取到有效内容。
		if !ok {
			slog.Warn("tail file close reopen", "filename", tails.Filename)
			time.Sleep(time.Second)
			continue
		}
		if line.Err != nil {	//如果line.Err不为nil，表示读取当前行时发生了错误，记录错误日志后跳过该行。
			slog.Error("tail read line error", "error", line.Err)
			continue
		}

		if !strings.Contains(line.Text, LOG_BASIC_FILTER_1) || !strings.Contains(line.Text, LOG_BASIC_FILTER_2) {
			continue
		}
		if strings.Contains(line.Text, LOG_BASIC_FILTER_3) {
			//已经在垃圾箱中了
			continue
		}

		go handle(line.Text)	//对于符合条件的日志行，调用go handle(line.Text)函数异步处理邮件信息。这样可以并行处理不同邮件的日志，提高处理效率。
	}

}

// 处理每一个邮件
func handle(brief string) {
	email_brief := EmailBrief{
		Brief: brief,
	}

	fields := strings.Split(brief, ",")
	for f := range fields {
		if strings.Contains(fields[f], "subject=") {
			email_brief.Subject = fields[f]
			email_brief.Subject = strings.TrimPrefix(email_brief.Subject, "subject=")
			email_brief.Subject = strings.ReplaceAll(email_brief.Subject, "\\", "")
		} else if strings.Contains(fields[f], "from=") {
			x2 := strings.Split(fields[f], ":")
			if len(x2) < 2 {
				continue
			}
			for xf := range x2 {
				if strings.Contains(x2[xf], "from=") {
					email_brief.From = x2[xf]
					break
				}
			}
			email_brief.From = strings.TrimPrefix(email_brief.From, "from=")
			email_brief.From = strings.TrimPrefix(email_brief.From, "<")
			email_brief.From = strings.TrimSuffix(email_brief.From, ">")
		} else if strings.Contains(fields[f], "to=") {
			email_brief.To = fields[f]
			email_brief.To = strings.TrimPrefix(email_brief.To, "to=")
			email_brief.To = strings.TrimPrefix(email_brief.To, "<")
			email_brief.To = strings.TrimSuffix(email_brief.To, ">")
		} else if strings.Contains(fields[f], "mid=") {
			email_brief.MID = fields[f]
			email_brief.MID = strings.TrimPrefix(email_brief.MID, "mid=")
	}

	// 第一轮：检查摘要黑名单
	spam_level := brief_black_check(&email_brief)
	slog.Debug("brief black list check", "spam_level", spam_level, "email", email_brief)

	// 第二轮：检查发送白名单
	wsl := brief_white_check(&email_brief)
	if wsl == SPAM_TRUST {
		spam_level = SPAM_TRUST
	}
	slog.Debug("brief white list check", "spam_level", wsl, "email", email_brief)

	// 第三轮：检查完整邮件内容
	if spam_level == SPAM_UNDETERMINED {
		fsl, features := full_eml_check(&email_brief)
		spam_level = fsl
		if features != nil {
			slog.Debug("full email check features", "features", features, "email", email_brief)
		} else {
			slog.Debug("full email check", "spam_level", fsl, "email", email_brief)
		}

	}

		// 第四部：处理Try-Run ,try_run为true时，只打印SPAM邮件，不送到垃圾箱
	if (spam_level == SPAM_DROP || spam_level == SPAM_TRASH) && *try_run {
		spam_level = SPAM_LOG
	}

	slog.Debug("final spam level report", "spam_level", spam_level, "email", email_brief, "rule", email_brief.matchedRule)

	var err error
	if spam_level == SPAM_LOG {//如果spam_level是SPAM_LOG，会将邮件信息记录到日志文件中，并备份邮件内容。
		if action_slog != nil {
			action_slog.Write([]byte(fmt.Sprintf("%v %v %v %v %v\n", time.Now().Format("2006-01-02 15:04:05"), email_brief.To, email_brief.MID, "LOG", email_brief.matchedRule)))
		}
		err = handle_spam_email_log(email_brief)
	} else if spam_level == SPAM_TRASH {//如果spam_level是SPAM_TRASH，会将邮件信息记录到垃圾箱中。
		if action_slog != nil {
			action_slog.Write([]byte(fmt.Sprintf("%v %v %v %v %v\n", time.Now().Format("2006-01-02 15:04:05"), email_brief.To, email_brief.MID, "TRASH", email_brief.matchedRule)))
		}
		err = handle_spam_email_trash(email_brief)
	} else if spam_level == SPAM_DROP {//如果spam_level是SPAM_DROP，会将邮件信息直接丢弃。
		if action_slog != nil {
			action_slog.Write([]byte(fmt.Sprintf("%v %v %v %v %v\n", time.Now().Format("2006-01-02 15:04:05"), email_brief.To, email_brief.MID, "DROP", email_brief.matchedRule)))
		}
		err = handle_spam_email_drop(email_brief)
	}
	if err != nil {
		slog.Error("handle spam email error", "error", err, "email", email_brief, "spam_level", spam_level)
	}
}

// 匹配规则检查
func rule_match(field, rule string) (ret bool) {
	if strings.HasPrefix(rule, "& ") {	//如果规则以& 开头，表示要进行精确匹配（即字段必须完全等于规则中去掉& 前缀的部分）。如果匹配成功，返回true；否则返回false
		new_rule := strings.TrimPrefix(rule, "& ")
		return field == new_rule
	} else if strings.HasPrefix(rule, "~ ") {//如果规则以~ 开头，表示要进行正则匹配（即字段必须匹配正则表达式）。如果匹配成功，返回true；否则返回false
		regex_c := regexMap[rule]
		return regex_c.MatchString(field)
	} else if strings.HasPrefix(rule, "~! ") {//如果规则以~! 开头，表示要进行反向正则匹配（即字段必须不匹配正则表达式）。如果匹配成功，返回false；否则返回true
		regex_c := regexMap[rule]
		return !regex_c.MatchString(field)
	} else if strings.HasPrefix(rule, "! ") {//如果规则以! 开头，表示要进行否定匹配（即字段必须不包含规则中去掉! 前缀的部分）。如果匹配成功，返回false；否则返回true
		new_rule := strings.TrimPrefix(rule, "! ")
		return !strings.Contains(field, new_rule)
	} else {//如果规则不以任何前缀开头，表示要进行模糊匹配（即字段必须包含规则中所有字符）。如果匹配成功，返回true；否则返回false
		return strings.Contains(field, rule)
	}
}

// brief_black_check
func brief_black_check(brief *EmailBrief) (spam_level SPAMLevel) {
	for _, filter := range config.Brief_Black_Filter {
		if rule_match(brief.From, filter) {
			slog.Info("brief check (black) matched", "filter", filter, "email", brief)
			brief.matchedRule = "brief_black_check"
			return SPAM_TRASH
		}
		if rule_match(brief.Subject, filter) {
			slog.Info("brief check (black) matched", "filter", filter, "email", brief)
			brief.matchedRule = "brief_black_check"
			return SPAM_TRASH
		}
	}
	return SPAM_UNDETERMINED
}

// brief_white_check
func brief_white_check(brief *EmailBrief) (spam_level SPAMLevel) {
	for _, filter := range config.Brief_White_Filter {
		if rule_match(brief.From, filter) {
			slog.Info("brief check (white) matched", "filter", filter, "email", brief)
			brief.matchedRule = "brief_white_check"
			return SPAM_TRUST
		}
	}
	return SPAM_UNDETERMINED
}

func feature_check(email_full *EmailFull) (spam_level SPAMLevel, featuresmap[string]int) {
	// 特征检测，分数低的暂时不log，分数高的为SPAM_LOG

	features := map[string]int{
		"邮件发送时间":                 0,
		"附件类型":                    0,
		"发件人显示姓名和电子邮件地址":   0,
		"URL超链接":                   0,
		"二维码":                     0,
		"域欺骗":                     0,
		"分散注意力的细节":             0,
		"收集敏感信息":                0,
		"紧迫感":                     0,
		"威胁的语言":                 0,
		"常见策略":                0,
		"html格式":                       0,
	}

	// 特征检测
	if !isEmailSentAtNormalTime(emailFull) {
		features["邮件发送时间"] = 2
	}
	if hasSuspiciousAttachment(emailFull) {
		features["附件类型"] = 2
	}
	if isSenderNameHidden(emailFull) {
		features["发件人显示姓名和电子邮件地址"] = 2
	}
	if checkHiddenUrlText(emailFull.Body) {
		features["URL超链接"] = 2
	}
	if hasQRCode(emailFull.Body) {
		features["二维码"] = 2
	}
	if isDomainSpoofing(emailFull.From) {
		features["域欺骗"] = 2
	}
	if hasDistractingDetails(emailFull.Body) {
		features["分散注意力的细节"] = 2
	}
	if isCollectingSensitiveInfo(emailFull.Body) {
		features["收集敏感信息"] = 2
	}
	if hasUrgency(emailFull.Body) {
		features["紧迫感"] = 2
	}
	if hasThreateningLanguage(emailFull.Body) {
		features["威胁的语言"] = 2
	}
	if matchesCommonScams(emailFull.Subject, emailFull.Body) {
		features["常见策略"] = 2
	}
	if isHtmlFormat(emailFull.Body) {
		features["html格式"] = 2
	}

	featuresSum := 0
	for _, value := range features {
		featuresSum += value
	}

	if featuresSum <5 {
		spam_level = SPAM_TRUST
	} else {
		spam_level = SPAM_LOG
	}

	// fmt.Println(featuresSum)
	return spam_level, features
	// return SPAM_UNDETERMINED
}

// 判断字符串是否包含中文字符
func containsChinese(str string) bool {
	for _, c := range str {
		if unicode.Is(unicode.Han, c) {
			return true
		}
	}
	return false
}

// 判断邮件是否属于系统管理者或学校部门
func isFromAdminOrSchoolDept(email *EmailFull) bool {
	adminOrSchoolDeptKeywords := []string{"财务", "计财", "系统管理员", "学校", "教务", "财务处", "Admin", "admin", "管理员", "系统"}
	// 判断发件人姓名或主题是否包含这些关键词
	for _, name := range email.FromName {
		for _, keyword := range adminOrSchoolDeptKeywords {
			if strings.Contains(name, keyword) {
				return true
			}
		}
	}
	for _, keyword := range adminOrSchoolDeptKeywords {
		if strings.Contains(email.Subject, keyword) {
			return true
		}
	}
	for _, addr := range email.From {
		for _, keyword := range adminOrSchoolDeptKeywords {
			if strings.Contains(addr.Address, keyword) {
				return true
			}
		}
	}
	return false
}

// 判断邮件发送时间是否合法
func isEmailSentAtNormalTime(email *EmailFull) bool {
	hour := email.Date.Hour()

	// 1. 中文邮件：不应在凌晨（0 点到 6 点之间）
	if containsChinese(email.Subject) || containsChinese(email.Body) {
		if hour >= 0 && hour < 6 {
			return false 
		}
	}

	// 2. 系统管理者或学校部门邮件：应该在工作时间（9 点到 18 点之间）
	if isFromAdminOrSchoolDept(email) {
		if hour < 9 || hour >= 18 {
			return false 
		}
	}

	return true
}

// 检查附件是否为压缩包类型
func checkIfCompressed(filename string) bool {
	compressedPattern := `^(zip|rar|7z|tar|gz|bz2|xz)$`
	match, _ := regexp.MatchString(compressedPattern, filename)
	return match
}

// 判断附件是否为可疑类型
func hasSuspiciousAttachment(email *EmailFull) bool {
	for _, att := range email.Attachment {
		if checkIfCompressed(att) || strings.HasSuffix(att, "html") {
			return true
		}
	}
	return false
}

// 判断发件人是否显示姓名和电子邮件地址
func isSenderNameHidden(email *EmailFull) bool {
	for _, from_address := range email.From {
		// 如果 Name 为空且 Address 有效，则认为是正常发件人
		if from_address.Name == "" {
			// 如果 Address 为空或无效，则认为发件人信息不完整
			if from_address.Address == "" || !isValidEmail(from_address.Address) {
				return true 
			}
		} else {
			return true 
		}
	}
	return false 
}

// 判断邮箱地址是否合法
func isValidEmail(email string) bool {
	emailPattern := `^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`
	match, _ := regexp.MatchString(emailPattern, email)
	return match
}

// 提取邮件正文中的URL
func extractUrlsFromEmailBody(body string) []string {
	// re := regexp.MustCompile(`https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+  `)
	// re := regexp.MustCompile(`https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+(?:/[-\w.;,/?:@&=+$%#]*|/)?`)
	re := regexp.MustCompile(`https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+`)
	urls := re.FindAllString(body, -1)
	return urls
}

// 检查URL后面的文本是否包含真实的URL
func checkHiddenUrlText(body string) (bool) {
	hiddenUrlTexts := []string{} 
	urls := extractUrlsFromEmailBody(body)

	for _, url := range urls {
		index := strings.Index(body, url)
		if index == -1 {
			continue
		}
		textAfterUrl := body[index+len(url):]
		// 查找文本中是否包含URL
		re := regexp.MustCompile(`https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+`)
		hiddenUrl := re.FindString(textAfterUrl)

		if hiddenUrl != "" {
			hiddenUrlTexts = append(hiddenUrlTexts, fmt.Sprintf("Hidden URL text found after '%s': '%s'", url, hiddenUrl))
			return true
		}
	}
	return false
}

// 判断邮件正文是否包含二维码（以base64编码的二维码图片形式存在）
func hasQRCode(body string) bool {
    re := regexp.MustCompile(`data:image/(png|jpeg|jpg|gif);base64,([A-Za-z0-9+/=]+)`)
    matches := re.FindAllString(body, -1)

    return len(matches) > 0
}

// Levenshtein 计算两个字符串之间的 Levenshtein 距离
func Levenshtein(a, b string) int {
	// 创建二维数组 dp，其中 dp[i][j] 表示 a 的前 i 个字符和 b 的前 j 个字符的 Levenshtein 距离
	lenA := len(a)
	lenB := len(b)
	dp := make([][]int, lenA+1)
	for i := range dp {
		dp[i] = make([]int, lenB+1)
	}

	// 初始化边界条件
	for i := 0; i <= lenA; i++ {
		dp[i][0] = i
	}
	for j := 0; j <= lenB; j++ {
		dp[0][j] = j
	}

	// 填充 dp 数组
	for i := 1; i <= lenA; i++ {
		for j := 1; j <= lenB; j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}

			dp[i][j] = int(math.Min(
				float64(dp[i-1][j]+1), // 删除
				math.Min(
					float64(dp[i][j-1]+1), // 插入
					float64(dp[i-1][j-1]+cost), // 替换
				),
			))
		}
	}

	return dp[lenA][lenB]
}


// 检查域名是否与合法域名相似
func isSimilarToUSTCDomain(senderDomain string, legalDomains []string) bool {
	similarityThreshold := 0.8

	for _, legalDomain := range legalDomains {
		// 使用 Levenshtein 距离来计算两个域名的相似度
		distance := Levenshtein(senderDomain, legalDomain)
		maxLen := max(len(senderDomain), len(legalDomain))
		similarity := 1 - float64(distance)/float64(maxLen)
		if similarity >= similarityThreshold && similarity != 1 {
			return true 
		}
	}
	return false
}

// 判断是否存在域名欺骗
func isDomainSpoofing(fromAddresses []*mail.Address) bool {
	legalDomains := []string{"ustc.edu.cn", "mail.ustc.edu.cn"}
	
	// 遍历所有发件人地址
	for _, fromAddress := range fromAddresses {
		parts := strings.Split(fromAddress.Address, "@")
		if len(parts) < 2 {
			continue 
		}

		senderDomain := parts[1] 
		if isSimilarToUSTCDomain(senderDomain, legalDomains) {
			return true 
		}
	}
	return false 
}


// 判断邮件正文是否包含干扰性信息（例如广告、无关链接等）
func hasDistractingDetails(body string) bool {
	distractingPatterns := []string{
		`(?i)(广告|促销|优惠|折扣|点击这里|立即购买|免费领取)`,
		`https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+`, 
		`(?i)(unsubscribe|退订|取消订阅|修改设置)`,
		`(?i)(click|submit|get started|立即注册|注册|加入)`,
		
	}

	for _, pattern := range distractingPatterns {
		re := regexp.MustCompile(pattern)
		if re.MatchString(body) {
			return true 
		}
	}

	return false 
}

// 判断邮件正文是否包含收集敏感信息的行为
func isCollectingSensitiveInfo(body string) bool {
	collectingPatterns := []string{ 
		`(点击|访问)\S*(链接|表单|填写|提交)`, 
		`(?i)(点击此链接|提供详细信息|提供账户信息|登录页面|验证账户|填写表单)`,     
		`(?i)(密码|银行卡号|信用卡号|身份证号|账号|信息|password)`, 
		`(?i)(secure|login|verification)\S*(page|form|link)`,
		`(?i)(user\s*info|personal\s*info|bank\s*details|card\s*number)`, 
	}

	for _, pattern := range collectingPatterns {
		re := regexp.MustCompile(pattern)
		if re.MatchString(body) {
			return true 
		}
	}
	return false 
}

// 判断邮件正文是否包含紧迫性信息（例如立即行动、限时优惠等）
func hasUrgency(body string) bool {
	urgencyPatterns := []string{
		`(?i)(立即|紧急|马上|限时|最后机会|现在行动|马上支付|务必|及时)`, 
	}
	for _, pattern := range urgencyPatterns {
		re := regexp.MustCompile(pattern)
		if re.MatchString(body) {
			return true 
		}
	}
	return false 
}

// 判断邮件正文是否包含威胁性语言（威胁、暴力）
func hasThreateningLanguage(body string) bool {
	threateningPatterns := []string{
		`(?i)(威胁|伤害|报复|杀死|敲诈|绑架|迫害|打击|毁灭)`,  
		`(?i)(否则|不然|否则我会|否则你将|否则会有|无视后果|未领取|即时奖金|即将|账户禁用)`,         
	}

	for _, pattern := range threateningPatterns {
		re := regexp.MustCompile(pattern)
		if re.MatchString(body) {
			return true 
		}
	}
	return false 
}

// 判断邮件的主题或正文是否包含常见的诈骗标志
func matchesCommonScams(subject, body string) bool {
	scamPatterns := []string{
		`(?i)(紧急|立即行动|无视后果|立即回复|未完成的交易|立即提供个人信息)`, 
		`(?i)(中奖|奖品|免费赠送|现金|未领取|即时奖金|你已经中奖|中奖)`,            
		`(?i)(银行账户|信用卡号|个人信息|社会安全号|银行卡号|密码|账号)`,          
		`(?i)(点击此链接|提供详细信息|提供账户信息|登录页面|验证账户|填写表单)`,     
		`(?i)(暂停|冻结|限制|账号问题|账户异常|账户安全问题)`,                   
		`(?i)(投资机会|赚钱机会|财务自由|无风险投资|薪酬|财务补贴|补贴领取|补贴|领取|通知|绩效|账户禁用|赚钱秘诀)`,    
		`(?i)(人道主义呼吁|紧急求助|灾难救助|需要你的帮助)`,   
		`(?i)您的账户异常|账户已冻结|密码重置失败|恢复访问权限|验证身份失败|限制访问权限|账户已锁定|安全警告通知|账户存在风险|检测到未授权访问|资金转移异常|支付失败提醒|未支付的账单|欠款通知单|逾期欠费提醒|退款申请失败|支付确认异常|交易记录异常|银行卡信息泄露|安全更新提醒|支付链接失效|邮件附件包含威胁|点击链接修复问题|下载文件以恢复|账户已失窃|立即处理账户问题|立即支付以恢复|检测到网络异常|账户升级提醒|即刻行动以避免冻结|服务中断警告|修复账户问题|信息泄露警告|账户绑定异常|资金已冻结|解冻账户提醒|联系客服以解决|账户盗用警告|恶意操作提醒|账户锁定通知|即刻核实账户信息|逾期费用提醒|停止扣款警告|银行通知异常|付款失败通知|附件可能包含威胁|资金损失警告|立即响应以避免损失`,                       
	}

	// 检查主题是否包含诈骗模式
	for _, pattern := range scamPatterns {
		re := regexp.MustCompile(pattern)
		if re.MatchString(subject) || re.MatchString(body) {
			return true 
		}
	}

	return false 
}

// 判断邮件正文是否包含有效的 HTML 格式
func isHtmlFormat(body string) bool {
	tokenizer := html.NewTokenizer(strings.NewReader(body))

	// 遍历 HTML 内容的所有标签
	for {
		tt := tokenizer.Next()
		switch tt {
		case html.ErrorToken:
			return false
		case html.StartTagToken, html.SelfClosingTagToken:
			token := tokenizer.Token()
			if token.Data == "html" || token.Data == "body" {
				return true
			}
		}
	}
}

// full email content check
func full_eml_check(brief *EmailBrief) (spam_level SPAMLevel, features map[string]int) {
	bin := *bin_dir
	out := bytes.NewBuffer([]byte{})
	cmd := exec.Command(bin, "--dump-msg", brief.To, brief.MID)//根据to和 mid，通过/home/coremail/bin/userutil --dump-msg to mid 
	cmd.Stdout = out
	err := cmd.Run()

	if err != nil {
		slog.Error("dump email error", "error", err, "cmd", cmd.Args, "brief", brief, "mid", brief.MID)
		return SPAM_UNDETERMINED, nil
	}

	r := strings.NewReader(out.String())
	msg, err := enmime.ReadEnvelope(r)
	if err != nil {
		slog.Error("parse email error", "error", err, "brief", brief, "mid", brief.MID)
		return SPAM_UNDETERMINED, nil
	}

	email_full := EmailFull{
		Mid: brief.MID,
		raw: msg,
	}

	// 获取邮件的发送时间（Date）
	dateHeader := msg.GetHeader("Date")
	if dateHeader != "" {
		parsedDate, err := time.Parse(time.RFC1123Z, dateHeader)
		if err != nil {
			slog.Debug("parse email Date error", "error", err, "date", dateHeader, "brief", brief, "mid", brief.MID)
		} else {
			email_full.Date = parsedDate
		}
	} else {
		slog.Debug("No Date header found", "brief", brief, "mid", brief.MID)
	}
	//from
	email_full.From, err = msg.AddressList("From")
	if err != nil {
		slog.Debug("parse email From error", "error", err, "from", email_full.From, "brief", brief, "mid", brief.MID)
		a := mail.Address{
			Address: brief.From,
			Name:    "",
		}
		email_full.From = []*mail.Address{
			&a,
		}
	}
	for _, from_address := range email_full.From {
		name := from_address.Name
		email_full.FromName = append(email_full.FromName, name)
	}
	//to
	email_full.To, err = msg.AddressList("To")
	if err != nil {
		slog.Debug("parse email To error", "error", err, "to", email_full.To, "brief", brief, "mid", brief.MID)
		a := mail.Address{
			Address: brief.To,
			Name:    "",
		}
		email_full.To = []*mail.Address{
			&a,
		}
	}
	for _, to_address := range email_full.To {
		name := to_address.Name
		email_full.ToName = append(email_full.ToName, name)
	}
	//subject
	email_full.Subject = msg.GetHeader("Subject")
	if email_full.Subject == "" {
		email_full.Subject = brief.Subject
	}
	//body
	email_full.Body = msg.Text + msg.HTML
	//attachment
	for _, part := range msg.Attachments {//遍历邮件附件
		key := part.FileName + ":" + part.ContentType
		cont := false
		for _, n := range email_full.Attachment {
			if n == key {
				cont = true
				break
			}
		}
		if !cont {
			email_full.Attachment = append(email_full.Attachment, key)
		}
	}

	matched_rule := ""
	for check_name, check_rules := range config.Full_Checker {//除了黑白名单外的规则
		matched_rule = check_name
		match := true

		for _, rule := range check_rules.Rules {
			if strings.ToUpper(rule.Field) == "FROM" {
				// 匹配 From 字段
				inner_match := false
				for _, from_a := range email_full.From {
					if rule_match(from_a.Address, rule.Filter) {
						inner_match = true
						break
					}
				}
				if !inner_match {
					match = false
				}
			} else if strings.ToUpper(rule.Field) == "TO" {
				// 检查 To 字段
				inner_match := false
				for _, to_a := range email_full.To {
					if rule_match(to_a.Address, rule.Filter) {
						inner_match = true
						break
					}
				}
				if !inner_match {
					match = false
				}
			} else if strings.ToUpper(rule.Field) == "FROM-NAME" {
				// 检查 From-Name
				inner_match := false
				for _, from_n := range email_full.FromName {
					if rule_match(from_n, rule.Filter) {
						inner_match = true
						break
					}
				}
				if !inner_match {
					match = false
				}
			} else if strings.ToUpper(rule.Field) == "TO-NAME" {
				// 检查 To-Name
				inner_match := false
				for _, to_n := range email_full.ToName {
					if rule_match(to_n, rule.Filter) {
						inner_match = true
						break
					}
				}
				if !inner_match {
					match = false
				}
			} else if strings.ToUpper(rule.Field) == "BODY" {
				// 检查 Body
				if !rule_match(email_full.Body, rule.Filter) {
					match = false
				}
			} else if strings.ToUpper(rule.Field) == "SUBJECT" {
				// 检查 Subject 字段
				if !rule_match(email_full.Subject, rule.Filter) {
					match = false
				}
			} else if strings.ToUpper(rule.Field) == "ATTACHMENT" {
				// 检查 Attachment 字段
				inner_match := false
				for _, attachment := range email_full.Attachment {
					if rule_match(attachment, rule.Filter) {
						inner_match = true
						break
					}
				}
				if !inner_match {
					match = false
				}
			} else {
				// 检查其他头部字段
				header_name := rule.Field
				header_value := email_full.raw.GetHeader(header_name)
				if !rule_match(header_value, rule.Filter) {
					match = false
				}
			}

			if !match {
				break
			}
		}

		if match {
			slog.Info("full email check match", "checker_name", check_name, "mail", email_full, "action", check_rules.Action, "rules", check_rules.Rules, "mid", brief.MID)
			brief.matchedRule = matched_rule
			if check_rules.Action == "LOG" {
				spam_level, features = feature_check(&email_full)
				if spam_level != SPAM_LOG {
					slog.Info("full email check match & feature check result", "checker_name", check_name, "spam_level", spam_level, "features", features, "email", email_full,  "action", check_rules.Action, "rules", check_rules.Rules, "mid", brief.MID)
					return spam_level, features
				}
				slog.Info("full email check match", "checker_name", check_name, "mail", email_full, "action", check_rules.Action, "rules", check_rules.Rules, "mid", brief.MID)
				return SPAM_LOG ,features
			} else if check_rules.Action == "TRASH" {
				spam_level, features = feature_check(&email_full)
				if spam_level != SPAM_LOG {
					slog.Info("full email check match & feature check result", "checker_name", check_name, "spam_level", spam_level, "features", features, "email", email_full,  "action", check_rules.Action, "rules", check_rules.Rules, "mid", brief.MID)
					return spam_level, features
				}
				slog.Info("full email check match", "checker_name", check_name, "mail", email_full, "action", check_rules.Action, "rules", check_rules.Rules, "mid", brief.MID)
				return SPAM_TRASH, features
			} else if check_rules.Action == "DROP" {
				slog.Info("full email check match", "checker_name", check_name, "mail", email_full, "action", check_rules.Action, "rules", check_rules.Rules, "mid", brief.MID)
				return SPAM_DROP, nil
			} else if check_rules.Action == "TRUST" {
				slog.Info("full email check match", "checker_name", check_name, "mail", email_full, "action", check_rules.Action, "rules", check_rules.Rules, "mid", brief.MID)
				return SPAM_TRUST, nil
			}
		}
	}
	spam_level, features = feature_check(&email_full)
	if spam_level != SPAM_UNDETERMINED {
		slog.Info("feature check result", "spam_level", spam_level, "features", features, "email", email_full, "mid", brief.MID)
		if spam_level == SPAM_TRUST {
			return SPAM_TRUST, nil
		} else if spam_level == SPAM_TRASH {
			return SPAM_TRASH, features
		} else if spam_level == SPAM_DROP {
			return SPAM_DROP, nil
		} else if spam_level == SPAM_LOG {
			return SPAM_LOG, features
		}
	}

	return SPAM_UNDETERMINED
}

// 处理垃圾邮件策略：打印出来
func handle_spam_email_log(brief EmailBrief) (err error) {
	slog.Info("SPAM EMAIL", "email", brief)

	today_str := time.Now().Format("2006-01-02")
	month_str := time.Now().Format("2006-01")
	dir_name := path.Join(*backup_dir, month_str)
	file_name := path.Join(dir_name, fmt.Sprintf("%v-%v-%v.eml", today_str, brief.MID, brief.To))

	if !Exists(dir_name) {
		err := os.Mkdir(dir_name, 0755)
		if err != nil {
			slog.Error("create dir error", "error", err)
			os.Exit(1)
		}
	}

	// 备份垃圾邮件
	out := bytes.NewBuffer([]byte{})
	cmd := exec.Command(*bin_dir, "--dump-msg", brief.To, brief.MID)
	cmd.Stdout = out
	err = cmd.Run()
	if err != nil {
		slog.Warn("dump SPAM email error", "error", err, "MID", brief.MID, "To", brief.To, "cmd", cmd.Args)
	}
	err = os.WriteFile(file_name, out.Bytes(), 0644)
	if err != nil {
		slog.Warn("dump SPAM email error", "error", err, "file", file_name)
	}
	return err
}

// 处理垃圾邮件策略：垃圾箱
func handle_spam_email_trash(brief EmailBrief) (err error) {
	err = handle_spam_email_log(brief)
	if err != nil {
		slog.Warn("log SPAM failed", "error", err)
	}

	// 放到垃圾箱中
	cmd := exec.Command(*bin_dir, "--move-old-msg-to-folder", brief.To, "5", "mid="+brief.MID)//将邮件放到垃圾箱中的命令，5表示垃圾箱ID
	err = cmd.Run()
	if err != nil {
		slog.Warn("move SPAM email to TRASH failed", "error", err, "cmd", cmd.Args, "email", brief)
	}
	slog.Info("move SPAM email to TRASH", "email", brief)
	return err
}

// 处理垃圾邮件策略：丢弃
func handle_spam_email_drop(brief EmailBrief) (err error) {
	err = handle_spam_email_log(brief)
	if err != nil {
		slog.Warn("log SPAM failed", "error", err)
	}

	// 放到垃圾箱中
	cmd := exec.Command(*bin_dir, "--delete-msg", brief.To, brief.MID)//删除邮件命令
	err = cmd.Run()
	if err != nil {
		slog.Warn("DROP SPAM email failed", "error", err, "cmd", cmd.Args, "email", brief)
	}
	slog.Info("DROP SPAM email", "email", brief)
	return err
}



func main() {
	var err error
	flag.Parse()//解析命令行参数

	log_f := os.Stdout
	if *log_file != "" {
		log_f, _ = os.OpenFile(*log_file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	}

	if *debug_flag {//如果开启了debug模式，则将日志级别设置为debug
		sth := slog.NewTextHandler(log_f, &slog.HandlerOptions{AddSource: true, Level: slog.LevelDebug})
		slog.SetDefault(slog.New(sth))
	} else {
		sth := slog.NewTextHandler(log_f, &slog.HandlerOptions{AddSource: false, Level: slog.LevelInfo})
		slog.SetDefault(slog.New(sth))
	}

	if *action_log_file != "" {//如果设置了动作日志文件，则打开日志文件
		action_slog, err = os.OpenFile(*action_log_file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
		if err != nil {
			slog.Error("open action log file error", "error", err, "file", *action_log_file)
			os.Exit(1)
		}
	}

	err = read_config()//读取配置文件
	if err != nil {
		slog.Error("read config file error", "error", err, "file", *conf_file)
		os.Exit(1)
	}
	slog.Debug("read config file success", "file", *conf_file, "config", config)
	serve()//启动服务  
}

func Exists(path string) bool {
	_, err := os.Stat(path) //os.Stat获取文件信息
	if err != nil {
		return os.IsExist(err)
	}
	return true
}

// 判断所给路径是否为文件夹
func IsDir(path string) bool {
	s, err := os.Stat(path)
	if err != nil {
		return false
	}
	return s.IsDir()
}

// 判断所给路径是否为文件
func IsFile(path string) bool {
	return !IsDir(path)
}
