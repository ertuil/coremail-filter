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

	matchedRule string
}

func (brief EmailBrief) String() string {
	return fmt.Sprintf("<From: %s, To: %s, Subject: %s, MID: %s>", brief.From, brief.To, brief.Subject, brief.MID)
}

type EmailFull struct {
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

func (email EmailFull) String() string {
	body_brief := email.Body[:min(len(email.Body), 100)]
	if len(body_brief) < len(email.Body) {
		body_brief += "..."
	}
	var from_list []string
	for _, from_a := range email.From {
		f := from_a.Name + " <" + from_a.Address + ">"
		from_list = append(from_list, f)
	}

	var to_list []string
	for _, to_a := range email.To {
		t := to_a.Name + " <" + to_a.Address + ">"
		to_list = append(to_list, t)
	}

	return fmt.Sprintf("<Mid: %v, From: %v, To: %v, Subject: %v, Body: %v>", email.Mid, from_list, to_list, email.Subject, body_brief)
}

const (
	LOG_BASIC_FILTER_1 = "channel=local"
	LOG_BASIC_FILTER_2 = "state=sent"
	LOG_BASIC_FILTER_3 = "folder=Bulk"

	SPAM_TRUST        SPAMLevel = 0
	SPAM_UNDETERMINED SPAMLevel = 10
	SPAM_LOG          SPAMLevel = 20
	SPAM_TRASH        SPAMLevel = 30
	SPAM_DROP         SPAMLevel = 40

	FULL_EMAIL_BODY_CHECK_RANGE = 65535
)

var (
	input_file      = flag.String("input", "/home/coremail/logs/deliveragent.log", "coremail log file path")
	conf_file       = flag.String("conf", "config.yaml", "filter config file path")
	log_file        = flag.String("log", "", "output log file, default: Stdout")
	action_log_file = flag.String("action_log", "", "action log")
	backup_dir      = flag.String("backup", "/log/coremail-filter", "backup dir，备份eml的目录")
	bin_dir         = flag.String("bin", "/home/coremail/bin/userutil", "coremail userutil path")
	try_run         = flag.Bool("try", false, "try run mode (只打印SPAM邮件，不送到垃圾箱)")
	debug_flag      = flag.Bool("debug", false, "debug mode")
	config          = ConfigProto{}

	action_slog *os.File

	regexMap = map[string]*regexp.Regexp{}
)

// 读取过滤配置文件
func read_config() (err error) {
	content_b, err := os.ReadFile(*conf_file)
	if err != nil {
		return err
	}

	err = yaml.Unmarshal(content_b, &config)
	if err != nil {
		return err
	}

	// 初始化初筛黑名单
	for _, v := range config.Brief_Black_Filter {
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
		Follow:    true,                                 // 是否跟随
		Location:  &tail.SeekInfo{Offset: 0, Whence: 2}, // 从文件的哪个地方开始读
		MustExist: true,                                 // 文件不存在不报错
		Poll:      true,
	}

	tails, err := tail.TailFile(*input_file, tail_config)
	if err != nil {
		slog.Error("tail file error", "error", err)
		os.Exit(1)
	}

	var (
		line *tail.Line
		ok   bool
	)
	for {
		line, ok = <-tails.Lines
		if !ok {
			slog.Warn("tail file close reopen", "filename", tails.Filename)
			time.Sleep(time.Second)
			continue
		}
		if line.Err != nil {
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

		go handle(line.Text)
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
		fsl := full_eml_check(&email_brief)
		spam_level = fsl
		slog.Debug("full email check", "spam_level", fsl, "email", email_brief)

	}

	// 第四部：处理Try-Run
	if (spam_level == SPAM_DROP || spam_level == SPAM_TRASH) && *try_run {
		spam_level = SPAM_LOG
	}

	slog.Debug("final spam level report", "spam_level", spam_level, "email", email_brief, "rule", email_brief.matchedRule)

	var err error
	if spam_level == SPAM_LOG {
		if action_slog != nil {
			action_slog.Write([]byte(fmt.Sprintf("%v %v %v %v %v\n", time.Now().Format("2006-01-02 15:04:05"), email_brief.To, email_brief.MID, "LOG", email_brief.matchedRule)))
		}
		err = handle_spam_email_log(email_brief)
	} else if spam_level == SPAM_TRASH {
		if action_slog != nil {
			action_slog.Write([]byte(fmt.Sprintf("%v %v %v %v %v\n", time.Now().Format("2006-01-02 15:04:05"), email_brief.To, email_brief.MID, "TRASH", email_brief.matchedRule)))
		}
		err = handle_spam_email_trash(email_brief)
	} else if spam_level == SPAM_DROP {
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
	if strings.HasPrefix(rule, "& ") {
		new_rule := strings.TrimPrefix(rule, "& ")
		return field == new_rule
	} else if strings.HasPrefix(rule, "~ ") {
		regex_c := regexMap[rule]
		return regex_c.MatchString(field)
	} else if strings.HasPrefix(rule, "~! ") {
		regex_c := regexMap[rule]
		return !regex_c.MatchString(field)
	} else if strings.HasPrefix(rule, "! ") {
		new_rule := strings.TrimPrefix(rule, "! ")
		return !strings.Contains(field, new_rule)
	} else {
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

// full email content check
func full_eml_check(brief *EmailBrief) (spam_level SPAMLevel) {
	bin := *bin_dir
	out := bytes.NewBuffer([]byte{})
	cmd := exec.Command(bin, "--dump-msg", brief.To, brief.MID)
	cmd.Stdout = out
	err := cmd.Run()

	if err != nil {
		slog.Error("dump email error", "error", err, "cmd", cmd.Args, "brief", brief, "mid", brief.MID)
		return SPAM_UNDETERMINED
	}

	r := strings.NewReader(out.String())
	msg, err := enmime.ReadEnvelope(r)
	if err != nil {
		slog.Error("parse email error", "error", err, "brief", brief, "mid", brief.MID)
		return SPAM_UNDETERMINED
	}

	email_full := EmailFull{
		Mid: brief.MID,
		raw: msg,
	}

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

	email_full.Subject = msg.GetHeader("Subject")
	if email_full.Subject == "" {
		email_full.Subject = brief.Subject
	}
	email_full.Body = msg.Text + msg.HTML

	for _, part := range msg.Attachments {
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
	for check_name, check_rules := range config.Full_Checker {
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
				return SPAM_LOG
			} else if check_rules.Action == "TRASH" {
				return SPAM_TRASH
			} else if check_rules.Action == "DROP" {
				return SPAM_DROP
			} else if check_rules.Action == "TRUST" {
				return SPAM_TRUST
			}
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
	cmd := exec.Command(*bin_dir, "--move-old-msg-to-folder", brief.To, "5", "mid="+brief.MID)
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
	cmd := exec.Command(*bin_dir, "--delete-msg", brief.To, brief.MID)
	err = cmd.Run()
	if err != nil {
		slog.Warn("DROP SPAM email failed", "error", err, "cmd", cmd.Args, "email", brief)
	}
	slog.Info("DROP SPAM email", "email", brief)
	return err
}

func main() {
	var err error
	flag.Parse()

	log_f := os.Stdout
	if *log_file != "" {
		log_f, _ = os.OpenFile(*log_file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	}

	if *debug_flag {
		sth := slog.NewTextHandler(log_f, &slog.HandlerOptions{AddSource: true, Level: slog.LevelDebug})
		slog.SetDefault(slog.New(sth))
	} else {
		sth := slog.NewTextHandler(log_f, &slog.HandlerOptions{AddSource: false, Level: slog.LevelInfo})
		slog.SetDefault(slog.New(sth))
	}

	if *action_log_file != "" {
		action_slog, err = os.OpenFile(*action_log_file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
		if err != nil {
			slog.Error("open action log file error", "error", err, "file", *action_log_file)
			os.Exit(1)
		}
	}

	err = read_config()
	if err != nil {
		slog.Error("read config file error", "error", err, "file", *conf_file)
		os.Exit(1)
	}
	slog.Debug("read config file success", "file", *conf_file, "config", config)
	serve()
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
