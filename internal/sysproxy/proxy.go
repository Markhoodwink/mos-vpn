package sysproxy

// Config задаёт адреса локальных прокси для системных настроек ОС.
type Config struct {
	HTTPAddr  string
	SOCKSAddr string
}
