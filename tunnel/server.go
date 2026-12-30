// 本文件实现 dns-tunnel 的服务端侧。
//
// 角色：监听 UDP/53(或委派 NS)、解析每条上行 DNS 查询、按命令字派发,
// 同时维护多个客户端 session,把上行字节写进真实 TCP 目标,把下行字节
// 通过 DNS 应答 RDATA 送回去。
//
// 核心结构（按粒度从大到小）：
//   - DNSServer        ：进程级,维护所有 session、监听 socket。
//   - Session          ：会话级,sessionID 索引；含 pending query（iodine 风格
//     非阻塞 lazy hold）、L1 dnsCache、L2 qmem、下行 stop-and-wait、stream 表。
//   - Stream           ：单个 TCP 流,有独立的 reader / writer goroutine。
//   - pendingQuery     ：非阻塞 lazy hold 的存储槽位；含 id2/from2 双发支持。
//
// 关键路径：
//  1. handleDNSRequest     —— 拆 QNAME、找 session、做三层去重 + pending 合并。
//  2. handleControl/Data   —— 按 meta 分派到具体命令处理或数据落盘。
//  3. handlePollWithAck    —— 非阻塞：有数据立即回；无数据存 pending 等 TCP reader 唤醒。
//  4. fulfillPending       —— TCP 数据到达时取出 pending 立即应答（含 id2/from2 双发）。
//  5. sendAndCacheTXT/NULL —— 唯一的"写 DNS 应答 + 缓存 L1"汇聚点。
//
// 并发模型：miekg/dns 按每条查询起一个 goroutine 调 handleDNSRequest。
// 同 session 多个并发 handler 之间靠 session.mu 串行化共享状态；
// 不同 session 之间几乎完全独立（仅 DNSServer.mu 在 getOrCreateSession 短暂持有）。
//
// 设计参考 iodine：
//   - 非阻塞 lazy：handler 不阻塞等数据，而是把查询存到 session.pendingList，
//     TCP reader 有新数据时通过 fulfillPending 立即应答。
//   - id2/from2 双发：解析器重试时合并为 pending.w2，应答时双发给两个出口。
//   - pending 超时：time.AfterFunc(lazyTimeout) 到期后回空 DownPkt。
package tunnel

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// dnsCacheEntry —— L1 缓存条目（per-session 的 dnsCache ring）。
//
// 缓存键：(name, qtype) 精确匹配；命中即重放 data。
// 大小写不敏感的命中用 lookupDNSCacheCI（path 上 0x20 改写过来的查询）。
type dnsCacheEntry struct {
	name   string
	qtype  uint16
	data   []byte
	isNULL bool // true 表示用 NULL 记录回；false 用 TXT。
}

// pendingQuery —— 非阻塞 lazy hold 的存储槽位（参考 iodine 的 users[userid].q）。
//
// 当 handlePollWithAck 发现无下行数据且 lazyMode=true 时，不阻塞 handler，
// 而是把当前查询的 ResponseWriter / Msg 存到 session.pendingList。TCP reader
// 有新数据时调 fulfillPending 取出并立即应答；超时（lazyTimeout）则回空 DownPkt。
//
// id2/from2 双发（参考 iodine 的 q.id2/q.from2）：解析器重试（同 QNAME
// 不同 DNS ID / 出口 IP）到达时，存入 w2/msg2。应答时同时写两个
// ResponseWriter，保证无论解析器选哪条转发给真实客户端都能收到一致的响应。
type pendingQuery struct {
	w   dns.ResponseWriter
	msg *dns.Msg
	q   dns.Question

	qnameLower string // strings.ToLower(q.Name)，用于合并匹配
	timer      *time.Timer

	// 解析器重试的第二路出口（id2/from2）
	w2    dns.ResponseWriter
	msg2  *dns.Msg
	hasW2 bool
}

type upFrame struct {
	sid  uint8
	data []byte
}

type downFlight struct {
	active       bool
	seq          uint8
	sid          uint8
	chunk        []byte
	streamClosed bool
	sentAt       time.Time
}

const (
	// dnsCacheSize —— L1 精确 / CI 缓存 ring 的容量。
	dnsCacheSize = 256
	// qmemSize —— L2 qmem CMC ring 的容量。
	qmemSize = 256
)

// Stream —— 服务端侧一条 TCP 流的运行态。
//
// 与 client 端 clientStream 对应,id 一一对齐。
type Stream struct {
	id            uint8
	conn          net.Conn
	downBuf       []byte // 真实 TCP read → 隧道下行
	upBuf         []byte // 隧道上行 → 真实 TCP write
	upSig         chan struct{}
	closed        bool
	notifiedClose bool
}

// Session —— 单个客户端的会话级状态。
//
// 锁规约：所有字段写都要持有 mu。
type Session struct {
	mu         sync.Mutex
	closed     bool      // session 已被关闭；后续 poll 走 Closed flag 路径
	lastActive time.Time // 任一上行 / 真实 TCP 读写都会刷新；超过 5 分钟由 cleanupSessions 回收

	streams       map[uint8]*Stream
	lastDownSched uint8 // getAnyDownChunk 的 round-robin 游标

	server *DNSServer // 反向引用，供 startTCPReader/Writer 调 fulfillPending

	// 上行累计 ack / reorder。upRecvSeq 是当前已交付到真实 TCP writer 队列的
	// 最新 seq；新 session 初始化为 254,因此第一帧固定期望 0。
	upRecvSeq uint8
	upReorder map[uint8]upFrame

	// 下行 session 级小窗口。每个 DNS query 仍只回一个 DownPkt,窗口来自多个 query 并发。
	downNext    uint8
	downFlights [maxWindow]downFlight

	// 握手协商出的会话级配置。握手完成后写入,后续只读。
	lazyMode    bool
	compression bool
	useNULL     bool
	maxFrag     int
	encoding    int
	window      int
	// respTotalBudget 是 cmdRespSize commit 来的"DNS 总响应字节预算"。0 = 未探测,
	// 走静态 maxFrag。>0 时按当前 q.Name 长度动态收紧 chunk 上限,避免"长 QNAME
	// + 大 rdata"组合超过递归路径的 UDP / EDNS 阈值被静默丢包。
	respTotalBudget int

	// L1 dnsCache ring：精确 / CI 命中 → 直接回放上次的 RDATA。
	dnsCache     [dnsCacheSize]dnsCacheEntry
	dnsCacheIdx  int
	dnsCacheFill int

	// L2 qmem 晚到重放 ring：键是完整 QNAME（大小写不敏感）+ qtype，不能只用 CMC。
	// CMC 只有 4 hex（16 bit 随机），qmem 满 256 条后新查询的 CMC 可能撞上旧条目；
	// 若只按 CMC 判重，会把新数据帧/控制帧误判成晚到重放并返回空包，造成 seq 缺口。
	qmemNames [qmemSize]string
	qmemTypes [qmemSize]uint16
	qmemIdx   int
	qmemFill  int

	// 非阻塞 lazy hold pending 列表。Phase 2 允许最多 window 个 pending,
	// 同 QNAME 仍合并到同一 pending 的 id2/from2 双发槽。
	pendingList []*pendingQuery
}

// Close —— 关 session。
// 关 streams 的真实 TCP socket,唤醒 writer goroutine 让它们退出。
// 多次调用安全（看 s.closed 守卫）。
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true

	pending := s.pendingList
	s.pendingList = nil
	ack := s.upRecvSeq
	for _, p := range pending {
		if p.timer != nil {
			p.timer.Stop()
		}
		go func(p *pendingQuery) {
			if s.server != nil {
				s.server.sendPendingResponse(s, p, &DownPkt{Ack: ack, Closed: true, LastFrag: true})
			}
		}(p)
	}

	for _, st := range s.streams {
		if !st.closed && st.conn != nil {
			st.conn.Close()
			st.closed = true
		}
		if st.upSig != nil {
			select {
			case st.upSig <- struct{}{}:
			default:
			}
		}
	}
}

// IsClosed —— 线程安全地读 closed 标志。getOrCreateSession 用它判断
// 老 session 是否还能复用。
func (s *Session) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// startTCPReader —— 真实 TCP 目标的 reader goroutine。
//
// 流程：阻塞 Read（30s deadline 防止 conn 永久挂着）→ 把字节 append 到 stream.downBuf
// → 调 fulfillPending 尝试立即应答存储的 pending 查询。Read 出错（包括 EOF）→
// 标记 closed + fulfillPending（可能触发 StreamClosed 通知）+ 唤醒 writer + 退出。
//
// 注意 deadline 失败（Timeout）不算错误,只是 continue 重新 Read。
func (st *Stream) startTCPReader(session *Session) {
	buf := make([]byte, 4096)
	for {
		session.mu.Lock()
		if st.closed {
			session.mu.Unlock()
			return
		}
		if len(st.downBuf) >= maxStreamBuffer {
			session.mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			continue
		}
		conn := st.conn
		session.mu.Unlock()
		if conn == nil {
			return
		}

		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := conn.Read(buf)
		if n > 0 {
			session.mu.Lock()
			st.downBuf = append(st.downBuf, buf[:n]...)
			downBufLen := len(st.downBuf)
			session.lastActive = time.Now()
			session.mu.Unlock()
			if session.server != nil && session.server.debug {
				log.Printf("stream %d: TCP read %d bytes -> downBuf (now=%d)", st.id, n, downBufLen)
			}

			if session.server != nil {
				session.server.fulfillPending(session)
			}
		}
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			session.mu.Lock()
			st.closed = true
			session.mu.Unlock()
			if st.conn != nil {
				st.conn.Close()
			}
			if session.server != nil && session.server.debug {
				log.Printf("stream %d: TCP read error/EOF: %v", st.id, err)
			}

			if session.server != nil {
				session.server.fulfillPending(session)
			}
			select {
			case st.upSig <- struct{}{}:
			default:
			}
			return
		}
	}
}

// getAnyDownChunk —— round-robin 从某个 stream 取出最多 maxSize 字节下行。
//
// **必须**持有 session.mu。
//
// 公平性细节（DESIGN.md §8.3）：
//   - 从 lastDownSched+1 开始扫,确保上次服务过的 stream 不会立刻又被选中。
//   - 循环 maxStreams+1 次让 `start` 自己也被遍历到（少一次就漏掉它）。
//   - sid==0 是哨兵,continue 跳过；多一次迭代不会冲掉真 stream。
func (s *Session) getAnyDownChunk(maxSize int) (uint8, []byte) {
	start := s.lastDownSched
	for i := 1; i <= maxStreams+1; i++ {
		sid := uint8((int(start) + i) % (maxStreams + 1))
		if sid == 0 {
			continue
		}
		st, ok := s.streams[sid]
		if !ok || len(st.downBuf) == 0 {
			continue
		}
		n := maxSize
		if n > len(st.downBuf) {
			n = len(st.downBuf)
		}
		chunk := make([]byte, n)
		copy(chunk, st.downBuf[:n])
		st.downBuf = st.downBuf[n:]
		s.lastDownSched = sid
		return sid, chunk
	}
	return 0, nil
}

// chunkLimitForQName —— 在 session.maxFrag 基础上,按 session.respTotalBudget
// 和当前查询的 QNAME 长度收紧每次 chunk 的上限。
//
// respTotalBudget==0（客户端未探测或未提交）时直接返回 maxFrag,行为退化为旧版。
// 否则按 "总响应预算 - QNAME字符数 - DNS固定开销 - DownPkt 头" 算出 rdata 能腾出
// 给 payload 的字节数,与 maxFrag 取 min。
//
// **必须**持有 session.mu（读 respTotalBudget / maxFrag）。
func (s *Session) chunkLimitForQName(qname string) int {
	base := s.maxFrag
	if s.respTotalBudget <= 0 {
		return base
	}
	qnameLen := len(qname)
	if qnameLen > 0 && qname[qnameLen-1] == '.' {
		qnameLen-- // miekg/dns 的 q.Name 带 trailing dot,字符预算按"不含点"算
	}
	perRdata := s.respTotalBudget - qnameLen - dnsRespOverhead
	perChunk := perRdata - downPktHeaderSize
	if perChunk <= 0 {
		return base
	}
	if perChunk < base {
		return perChunk
	}
	return base
}

// getClosedStreamToNotify —— 选一个"已关闭但还没通知 client + downBuf 已空"的 stream 来发 StreamClosed。
//
// **必须**持有 session.mu。
func (s *Session) getClosedStreamToNotify() uint8 {
	for _, st := range s.streams {
		if st.closed && !st.notifiedClose && len(st.downBuf) == 0 {
			st.notifiedClose = true
			return st.id
		}
	}
	return 0
}

// **必须**持有 session.mu。
func (s *Session) countDownFlights() int {
	n := 0
	for i := range s.downFlights {
		if s.downFlights[i].active {
			n++
		}
	}
	return n
}

// **必须**持有 session.mu。
func (s *Session) firstFreeDownSlot() int {
	for i := range s.downFlights {
		if !s.downFlights[i].active {
			return i
		}
	}
	return -1
}

// **必须**持有 session.mu。
func (s *Session) addDownDataFlight(sid uint8, chunk []byte) (downFlight, int) {
	slot := s.firstFreeDownSlot()
	seq := s.downNext
	s.downNext = nextSeq(s.downNext)
	flight := downFlight{active: true, seq: seq, sid: sid, chunk: chunk, sentAt: time.Now()}
	s.downFlights[slot] = flight
	return flight, slot
}

// **必须**持有 session.mu。
func (s *Session) addDownCloseFlight(sid uint8) (downFlight, int) {
	slot := s.firstFreeDownSlot()
	seq := s.downNext
	s.downNext = nextSeq(s.downNext)
	flight := downFlight{active: true, seq: seq, sid: sid, streamClosed: true, sentAt: time.Now()}
	s.downFlights[slot] = flight
	return flight, slot
}

// **必须**持有 session.mu。
func (s *Session) releaseDownAck(ack uint8) []uint8 {
	var released []uint8
	for i := range s.downFlights {
		f := &s.downFlights[i]
		if !f.active {
			continue
		}
		if ackCovers(ack, f.seq) {
			released = append(released, f.seq)
			s.downFlights[i] = downFlight{}
		}
	}
	return released
}

// **必须**持有 session.mu。
func (s *Session) oldestDownFlight() *downFlight {
	var oldest *downFlight
	for i := range s.downFlights {
		f := &s.downFlights[i]
		if !f.active {
			continue
		}
		if oldest == nil || f.sentAt.Before(oldest.sentAt) {
			oldest = f
		}
	}
	return oldest
}

// **必须**持有 session.mu。
func (s *Session) removePending(expected *pendingQuery) bool {
	for i, p := range s.pendingList {
		if p == expected {
			s.pendingList = append(s.pendingList[:i], s.pendingList[i+1:]...)
			return true
		}
	}
	return false
}

// **必须**持有 session.mu。
func (s *Session) popOldestPending() *pendingQuery {
	if len(s.pendingList) == 0 {
		return nil
	}
	p := s.pendingList[0]
	s.pendingList = s.pendingList[1:]
	if p.timer != nil {
		p.timer.Stop()
	}
	return p
}

// saveToDNSCache —— L1：把响应字节存进 dnsCache ring。
// **必须**持有 s.mu。所有响应都通过 sendAndCacheTXT/NULL 走这里,无需特殊路径。
func (s *Session) saveToDNSCache(name string, qtype uint16, data []byte, isNULL bool) {
	entry := &s.dnsCache[s.dnsCacheIdx]
	entry.name = name
	entry.qtype = qtype
	entry.data = make([]byte, len(data))
	copy(entry.data, data)
	entry.isNULL = isNULL
	s.dnsCacheIdx = (s.dnsCacheIdx + 1) % dnsCacheSize
	if s.dnsCacheFill < dnsCacheSize {
		s.dnsCacheFill++
	}
}

// lookupDNSCache —— L1：精确匹配查找。**必须**持有 s.mu。
// 命中即回放,完全 bit-identical 的查询用同一份 RDATA 应答。
func (s *Session) lookupDNSCache(name string, qtype uint16) *dnsCacheEntry {
	for i := 0; i < s.dnsCacheFill; i++ {
		e := &s.dnsCache[i]
		if e.qtype == qtype && e.name == name {
			return e
		}
	}
	return nil
}

// lookupDNSCacheCI —— L1：大小写不敏感查找。**必须**持有 s.mu。
// 用于"路径上 0x20-bit 随机化"过的重传——QNAME 大小写翻乱但其它都一样。
func (s *Session) lookupDNSCacheCI(name string, qtype uint16) *dnsCacheEntry {
	lower := strings.ToLower(name)
	for i := 0; i < s.dnsCacheFill; i++ {
		e := &s.dnsCache[i]
		if e.qtype == qtype && strings.ToLower(e.name) == lower {
			return e
		}
	}
	return nil
}

// qmemContains —— L2：完整 QNAME（大小写不敏感）+ qtype 是否在 qmem 里见过。
// 必须匹配完整查询，不能用 2 字节随机 CMC 作为唯一键；否则 CMC 碰撞会把新查询
// 误判成晚到重放。**必须**持有 s.mu。
func (s *Session) qmemContains(name string, qtype uint16) bool {
	lower := strings.ToLower(name)
	for i := 0; i < s.qmemFill; i++ {
		if s.qmemTypes[i] == qtype && s.qmemNames[i] == lower {
			return true
		}
	}
	return false
}

// saveToQmem —— L2：把完整 QNAME（大小写不敏感）+ qtype 存进 qmem ring。
// 在 handleDNSRequest 注册"首发"查询时调用。**必须**持有 s.mu。
func (s *Session) saveToQmem(name string, qtype uint16) {
	s.qmemNames[s.qmemIdx] = strings.ToLower(name)
	s.qmemTypes[s.qmemIdx] = qtype
	s.qmemIdx = (s.qmemIdx + 1) % qmemSize
	if s.qmemFill < qmemSize {
		s.qmemFill++
	}
}

// DNSServer —— 进程级状态。
//
// 字段：
//   - dnsListener      ：监听地址（"0.0.0.0:53" 之类）。
//   - tcpDest          ：真实 TCP 目标地址（host:port）；每个 stream open 时 dial 它。
//   - sessions         ：sessionID → Session,所有客户端会话；mu 保护。
//   - domain           ：NS 委派模式下的服务端域（"t.example.com"）；空表示直连模式。
//   - parentDomain     ：domain 的父域,用于 SOA/NS 回包。
//   - domainPartsCount ：domain 用 "." 切的段数,handleDNSRequest 从尾部切掉这么多段还原 tunnelParts。
type DNSServer struct {
	dnsListener      string
	tcpDest          string
	sessions         map[string]*Session
	mu               sync.Mutex
	debug            bool
	key              string
	domain           string
	parentDomain     string
	domainPartsCount int

	// 生命周期字段。**runMu 同时保护 running / closed / quit / dnsServerInst**。
	runMu         sync.RWMutex
	running       bool
	closed        bool
	quit          chan struct{}
	dnsServerInst *dns.Server
}

// NewDNSServer —— 构造服务端。
func NewDNSServer(dnsListener, tcpDest string, debug bool, key string, domain string, logToFile bool) *DNSServer {
	if logToFile {
		if _, err := EnableFileLog(); err != nil {
			log.Printf("NewDNSServer: EnableFileLog failed: %v (falling back to stderr)", err)
		}
	}
	domainParts := 1
	parentDomain := domain
	if domain != "" {
		domainParts = len(strings.Split(domain, "."))
		idx := strings.Index(domain, ".")
		if idx >= 0 {
			parentDomain = domain[idx+1:]
		}
	}
	return &DNSServer{
		dnsListener:      dnsListener,
		tcpDest:          tcpDest,
		sessions:         make(map[string]*Session),
		debug:            debug,
		key:              key,
		domain:           domain,
		parentDomain:     parentDomain,
		domainPartsCount: domainParts,
	}
}

// Close —— 优雅停止 DNS 监听 + 通知 cleanupSessions 退出。多次调用安全。
func (s *DNSServer) Close() {
	s.runMu.Lock()
	s.closed = true
	s.running = false
	quit := s.quit
	inst := s.dnsServerInst
	s.dnsServerInst = nil
	s.runMu.Unlock()

	if quit != nil {
		select {
		case <-quit:
		default:
			close(quit)
		}
	}
	if inst != nil {
		inst.Shutdown()
	}
}

// IsRunning —— 用 RLock 允许并发查询,与 DNSClient.IsRunning 语义对齐。
func (s *DNSServer) IsRunning() bool {
	s.runMu.RLock()
	defer s.runMu.RUnlock()
	return s.running
}

// MarkRunning —— 给外部库使用者用的"我打算 Start 了"标记。
func (s *DNSServer) MarkRunning() {
	s.runMu.Lock()
	s.running = true
	s.runMu.Unlock()
}

// Start —— 启动后台清理 + DNS UDP 监听。阻塞调用,返回即代表致命错误。
func (s *DNSServer) Start() error {
	s.runMu.Lock()
	if s.closed {
		s.runMu.Unlock()
		return fmt.Errorf("server has been closed; create a new DNSServer to restart")
	}
	s.running = true
	if s.quit == nil {
		s.quit = make(chan struct{})
	}
	quit := s.quit
	s.runMu.Unlock()
	defer func() {
		s.runMu.Lock()
		s.running = false
		s.runMu.Unlock()
	}()

	go s.cleanupSessions(quit)

	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handleDNSRequest)
	server := &dns.Server{Addr: s.dnsListener, Net: "udp", Handler: mux}

	s.runMu.Lock()
	if s.closed {
		s.runMu.Unlock()
		return nil
	}
	s.dnsServerInst = server
	s.runMu.Unlock()

	if s.debug {
		log.Printf("DNS server on %s (UDP)", s.dnsListener)
	}
	return server.ListenAndServe()
}

// getOrCreateSession —— 按 sessionID 查找或新建 Session。
//
// 只有 cmdVersion 可以创建未知 session。服务端重启后,客户端还会带旧
// sessionID 继续发送 poll/data/open stream；这些运行期请求必须返回
// SESSION_RESET,让客户端换 sessionID 重握手,不能静默创建半初始化 session。
func (s *DNSServer) getOrCreateSession(sessionID string, meta UpMeta) (*Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, exists := s.sessions[sessionID]
	if exists && !session.IsClosed() {
		return session, true, nil
	}

	if !meta.IsControl || meta.Command != cmdVersion {
		return nil, false, nil
	}

	session = &Session{
		lastActive:  time.Now(),
		maxFrag:     maxDownPayloadTXT,
		encoding:    EncBase32,
		compression: false,
		lazyMode:    true,
		useNULL:     false,
		upRecvSeq:   maxSeqNo, // 累计 ack 初始为"0 的前一个",避免 future seq 误 ack seq=0
		upReorder:   make(map[uint8]upFrame),
		downNext:    1, // 从 1 开始,避免与客户端初始 ack=0 产生歧义
		window:      1,
		streams:     make(map[uint8]*Stream),
		server:      s,
	}

	s.sessions[sessionID] = session
	if s.debug {
		log.Printf("New session %s", sessionID)
	}
	return session, true, nil
}

// openStream —— 给指定 streamID 建立到真实 TCP 目标的连接。
//
// 流程：
//  1. 持锁检查 stream：仍活跃则幂等返回 nil；已关闭的旧条目删除后重新拨号。
//  2. 不持锁做 DNS 解析 + dial（最长 10s,不能持锁否则阻塞整个 session）。
//  3. 持锁再次检查 + 注册 stream + 启动 reader / writer goroutine。
func (s *DNSServer) openStream(session *Session, streamID uint8) error {
	if !validStreamID(streamID) {
		return fmt.Errorf("invalid stream ID %d", streamID)
	}
	session.mu.Lock()
	existingStream, exists := session.streams[streamID]
	if exists && !existingStream.closed {
		session.mu.Unlock()
		return nil
	}
	var oldConn net.Conn
	if exists {
		// Stream IDs are only 1..254 and wrap. A closed stream must not make a
		// later cmdOpenStream for the same ID silently succeed without dialing a
		// new TCP connection; otherwise the client's next request on the reused ID
		// hangs forever. Drop the stale entry and dial a fresh stream below.
		delete(session.streams, streamID)
		oldConn = existingStream.conn
	}
	session.mu.Unlock()
	if oldConn != nil {
		oldConn.Close()
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	host, port, err := net.SplitHostPort(s.tcpDest)
	if err != nil {
		return fmt.Errorf("bad address %s: %v", s.tcpDest, err)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("resolve %s: %v", host, err)
	}
	var ipv4 net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			ipv4 = ip
			break
		}
	}
	if ipv4 == nil {
		return fmt.Errorf("no IPv4 for %s", host)
	}
	conn, err := dialer.Dial("tcp4", net.JoinHostPort(ipv4.String(), port))
	if err != nil {
		return fmt.Errorf("connect failed: %v", err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(30 * time.Second)
	}

	st := &Stream{id: streamID, conn: conn, upSig: make(chan struct{}, 1)}

	session.mu.Lock()
	if existing, exists := session.streams[streamID]; exists {
		if !existing.closed {
			session.mu.Unlock()
			conn.Close()
			return nil
		}
		// Another goroutine replaced the stale entry while we were dialing; keep
		// our new connection only if the entry is still closed/stale.
		if existing.conn != nil {
			existing.conn.Close()
		}
	}
	session.streams[streamID] = st
	session.lastActive = time.Now()
	session.mu.Unlock()

	go st.startTCPReader(session)
	go st.startTCPWriter(session)
	if s.debug {
		log.Printf("Stream %d: TCP → %s", streamID, s.tcpDest)
	}
	return nil
}

// startTCPWriter —— 把 upBuf 的字节异步写进真实 TCP 目标。
func (st *Stream) startTCPWriter(session *Session) {
	for {
		session.mu.Lock()
		closed := st.closed
		buf := st.upBuf
		st.upBuf = nil
		session.mu.Unlock()
		if len(buf) > 0 {
			st.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_, err := st.conn.Write(buf)
			st.conn.SetWriteDeadline(time.Time{})
			if err != nil {
				session.mu.Lock()
				st.closed = true
				session.mu.Unlock()
				st.conn.Close()
				if session.server != nil {
					session.server.fulfillPending(session)
				}
				return
			}
			continue
		}
		if closed {
			if st.conn != nil {
				st.conn.Close()
			}
			return
		}
		select {
		case <-st.upSig:
		case <-time.After(2 * time.Second):
		}
	}
}

// handleDNSRequest —— 服务端 DNS 入口。每条查询由 miekg/dns 的内部 goroutine 调用。
//
// 去重层（L1 精确 → pending 合并 → L1 CI → L2 qmem）：
//
//  1. L1 精确缓存：bit-identical 的重传（同 QNAME 同 qtype），直接
//     回放上次的应答字节。
//
//  2. pending 合并（iodine id2/from2）：同 session 已有 pending 查询且
//     QNAME 大小写不敏感匹配——这是解析器从第二个出口 IP 重试的查询。
//     存为 w2/msg2，应答时双发。
//
//  3. L1 大小写不敏感缓存：路径上有"0x20-bit"随机化的解析器时，
//     重传的 QNAME 字面变化但语义相同。
//
//  4. L2 qmem 晚到重放：完整 QNAME（大小写不敏感）+ qtype 已存过但 L1 已经轮转出去。
//     只按 CMC 判重会因 16-bit CMC 碰撞误丢新查询（包括序列回绕后的新帧）。
func (s *DNSServer) handleDNSRequest(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) == 0 {
		return
	}

	question := r.Question[0]
	if s.debug {
		log.Printf("DNS: %s type=%d from=%s", question.Name, question.Qtype, w.RemoteAddr())
	}

	msg := new(dns.Msg)
	msg.SetReply(r)
	if opt := r.IsEdns0(); opt != nil {
		msg.SetEdns0(opt.UDPSize(), opt.Do())
	} else {
		msg.SetEdns0(4096, false)
	}

	parts := strings.Split(strings.TrimSuffix(question.Name, "."), ".")
	minParts := 4 + s.domainPartsCount
	if len(parts) < minParts {
		if s.domain != "" {
			s.handleStandardQuery(w, r, msg, question)
			return
		}
		msg.Rcode = dns.RcodeFormatError
		w.WriteMsg(msg)
		return
	}

	tunnelParts := parts[:len(parts)-s.domainPartsCount]
	if len(tunnelParts) < 4 {
		msg.Rcode = dns.RcodeFormatError
		w.WriteMsg(msg)
		return
	}

	sessionID := strings.ToUpper(tunnelParts[len(tunnelParts)-1])
	metaStr := strings.ToLower(tunnelParts[len(tunnelParts)-2])
	dataStr := strings.Join(tunnelParts[1:len(tunnelParts)-2], ".")

	if s.debug {
		log.Printf("  session=%s meta=%s data=%s", sessionID, metaStr, dataStr)
	}

	meta, err := ParseMeta(metaStr)
	if err != nil {
		if s.debug {
			log.Printf("  bad meta: %v", err)
		}
		msg.Rcode = dns.RcodeFormatError
		w.WriteMsg(msg)
		return
	}

	session, ok, err := s.getOrCreateSession(sessionID, meta)
	if err != nil {
		if s.debug {
			log.Printf("  session error: %v", err)
		}
		msg.Rcode = dns.RcodeServerFailure
		w.WriteMsg(msg)
		return
	}
	if !ok {
		s.sendSessionReset(w, msg, question, sessionID, meta)
		return
	}

	// ── 四层去重 ──

	session.mu.Lock()

	// L1 精确缓存
	if cached := session.lookupDNSCache(question.Name, question.Qtype); cached != nil {
		session.mu.Unlock()
		if s.debug {
			log.Printf("  dedup: L1 dnscache hit (exact)")
		}
		if cached.isNULL {
			s.sendNULL(w, msg, question, cached.data)
		} else {
			s.sendTXT(w, msg, question, string(cached.data))
		}
		return
	}

	// pending 合并（iodine id2/from2）：同 QNAME 的解析器重试存为双发目标。
	// miekg/dns 的 UDP ResponseWriter 在 handler 返回后仍可写（不会自动 Close），
	// 因此存下来延迟使用是安全的。
	qnameLower := strings.ToLower(question.Name)
	for _, pending := range session.pendingList {
		if qnameLower != pending.qnameLower {
			continue
		}
		if !pending.hasW2 {
			pending.w2 = w
			pending.msg2 = msg
			pending.hasW2 = true
		} else {
			// 已有 w2，替换为最新的重试（第三次重试覆盖第二次）
			pending.w2 = w
			pending.msg2 = msg
		}
		session.mu.Unlock()
		if s.debug {
			log.Printf("  dedup: pending merge (id2/from2)")
		}
		return
	}

	// L1 大小写不敏感缓存
	if cached := session.lookupDNSCacheCI(question.Name, question.Qtype); cached != nil {
		session.mu.Unlock()
		if s.debug {
			log.Printf("  dedup: L1 dnscache hit (CI)")
		}
		if cached.isNULL {
			s.sendNULL(w, msg, question, cached.data)
		} else {
			s.sendTXT(w, msg, question, string(cached.data))
		}
		return
	}

	// L2 qmem 晚到重放（完整 QNAME + qtype；不能只看 CMC）
	if session.qmemContains(qnameLower, question.Qtype) {
		ack := session.upRecvSeq
		session.mu.Unlock()
		if s.debug {
			log.Printf("  dedup: L2 qmem late-replay, empty DownPkt (name=%s)", question.Name)
		}
		s.sendDownPkt(w, msg, question, session, &DownPkt{Ack: ack, LastFrag: true})
		return
	}

	// 本 goroutine 是该查询的"首发"。记录 qmem。
	session.saveToQmem(qnameLower, question.Qtype)
	session.mu.Unlock()

	if meta.IsControl {
		s.handleControl(w, msg, question, session, meta, dataStr)
	} else {
		s.handleData(w, msg, question, session, meta, dataStr)
	}
}

// sendResponse —— 按 qtype 路由：NULL 走 sendAndCacheNULL,TXT 走 sendAndCacheTXT。
func (s *DNSServer) sendResponse(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, session *Session, text string) {
	if q.Qtype == dns.TypeNULL {
		s.sendAndCacheNULL(w, msg, q, session, []byte(text))
	} else {
		s.sendAndCacheTXT(w, msg, q, session, text)
	}
}

func (s *DNSServer) sendAndCacheNULL(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, session *Session, data []byte) {
	session.mu.Lock()
	session.saveToDNSCache(q.Name, q.Qtype, data, true)
	session.mu.Unlock()
	s.sendNULL(w, msg, q, data)
}

func (s *DNSServer) sendAndCacheTXT(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, session *Session, text string) {
	session.mu.Lock()
	session.saveToDNSCache(q.Name, q.Qtype, []byte(text), false)
	session.mu.Unlock()
	s.sendTXT(w, msg, q, text)
}

func (s *DNSServer) sendSessionReset(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, sessionID string, meta UpMeta) {
	if s.debug {
		kind := "data"
		if meta.IsControl {
			kind = fmt.Sprintf("control cmd=0x%02x", meta.Command)
		}
		log.Printf("  unknown session %s for %s, sending SESSION_RESET", sessionID, kind)
	}
	if q.Qtype == dns.TypeNULL {
		s.sendNULL(w, msg, q, []byte(sessionResetText))
	} else {
		s.sendTXT(w, msg, q, sessionResetText)
	}
}

// handleControl —— 处理控制帧（meta.Seq == 0xFF 的查询）。
//
// 每个 case 都是**幂等**的：重复执行不会破坏协议。
func (s *DNSServer) handleControl(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, session *Session, meta UpMeta, dataStr string) {
	switch meta.Command {
	case cmdVersion:
		if meta.Param != protoVersion {
			if s.debug {
				log.Printf("  version mismatch: client=%d server=%d, rejecting", meta.Param, protoVersion)
			}
			session.mu.Lock()
			session.closed = true
			session.mu.Unlock()
			s.sendResponse(w, msg, q, session, fmt.Sprintf("VERR,%d", protoVersion))
			return
		}
		resp := fmt.Sprintf("V,%d,%s", protoVersion, formatSize(maxDownPayloadTXT))
		s.sendResponse(w, msg, q, session, resp)

	case cmdFragSize:
		size, err := parseSize(dataStr)
		if err != nil || size <= 0 || size > 2000 {
			s.sendResponse(w, msg, q, session, "ERR")
			return
		}
		if meta.Param == 1 {
			payload := size - downPktHeaderSize
			if payload < 100 {
				payload = size
			}
			session.mu.Lock()
			session.maxFrag = payload
			session.mu.Unlock()
			s.sendResponse(w, msg, q, session, "OK")
			if s.debug {
				log.Printf("  commit maxFrag = %d (probe size %d)", payload, size)
			}
			return
		}
		if q.Qtype == dns.TypeNULL {
			s.sendAndCacheNULL(w, msg, q, session, generateNULLFragSizeProbe(size, s.key))
		} else {
			s.sendAndCacheTXT(w, msg, q, session, encodeDNSSafe(generateFragSizeProbe(size), EncBase32))
		}

	case cmdLazy:
		session.mu.Lock()
		session.lazyMode = meta.Param == 1
		session.mu.Unlock()
		s.sendResponse(w, msg, q, session, "OK")
		if s.debug {
			log.Printf("  lazy mode = %v", meta.Param == 1)
		}

	case cmdCompress:
		session.mu.Lock()
		session.compression = meta.Param == 1
		session.mu.Unlock()
		s.sendResponse(w, msg, q, session, "OK")
		if s.debug {
			log.Printf("  compression = %v", meta.Param == 1)
		}

	case cmdWindow:
		if meta.Param == 0 {
			session.mu.Lock()
			actual := session.window
			session.mu.Unlock()
			if actual < 1 {
				actual = 1
			}
			s.sendResponse(w, msg, q, session, fmt.Sprintf("OK,%d", actual))
			if s.debug {
				log.Printf("  window probe ack (current %d)", actual)
			}
			return
		}
		requested := int(meta.Param)
		if requested < 1 {
			requested = 1
		}
		actual := requested
		if actual > maxWindow {
			actual = maxWindow
		}
		session.mu.Lock()
		session.window = actual
		session.mu.Unlock()
		s.sendResponse(w, msg, q, session, fmt.Sprintf("OK,%d", actual))
		if s.debug {
			log.Printf("  window = %d (requested %d)", actual, requested)
		}

	case cmdRecType:
		if meta.Param == 1 {
			session.mu.Lock()
			session.useNULL = true
			session.maxFrag = maxDownPayloadNULL
			session.mu.Unlock()
			s.sendAndCacheNULL(w, msg, q, session, []byte("NULLOK"))
		} else {
			encTestData := []byte{0x00, 0x55, 0xAA, 0xFF, 0x01, 0x7F, 0x80, 0xFE}
			decoded, err := decodeDNSSafe(dataStr, EncBase64)
			if err == nil && len(decoded) == len(encTestData) {
				match := true
				for i := range encTestData {
					if decoded[i] != encTestData[i] {
						match = false
						break
					}
				}
				if match {
					session.mu.Lock()
					session.encoding = EncBase64
					session.mu.Unlock()
					s.sendResponse(w, msg, q, session, "ENCOK")
					return
				}
			}
			if s.debug {
				log.Printf("  encoding test failed (0x20 corruption?)")
			}
			s.sendResponse(w, msg, q, session, "ERR")
		}

	case cmdClose:
		session.Close()
		s.sendResponse(w, msg, q, session, "OK")

	case cmdPoll:
		s.handlePollWithAck(w, msg, q, session, meta.Param, true)

	case cmdOpenStream:
		streamID := meta.Param
		if !validStreamID(streamID) {
			s.sendResponse(w, msg, q, session, "ERR")
			return
		}
		if err := s.openStream(session, streamID); err != nil {
			if s.debug {
				log.Printf("  stream %d open error: %v", streamID, err)
			}
			s.sendResponse(w, msg, q, session, "ERR")
			return
		}
		s.sendResponse(w, msg, q, session, "OK")
		if s.debug {
			log.Printf("  opened stream %d", streamID)
		}

	case cmdCloseStream:
		streamID := meta.Param
		session.mu.Lock()
		st, ok := session.streams[streamID]
		if ok {
			// The client has explicitly abandoned this stream. Remove it from the
			// session map so a later cmdOpenStream can reuse the 1..254 stream ID
			// and actually establish a new TCP connection.
			delete(session.streams, streamID)
			st.closed = true
		}
		session.mu.Unlock()
		if ok && st.conn != nil {
			st.conn.Close()
		}
		if ok && st.upSig != nil {
			select {
			case st.upSig <- struct{}{}:
			default:
			}
		}
		s.sendResponse(w, msg, q, session, "OK")
		if s.debug {
			log.Printf("  closed stream %d", streamID)
		}

	case cmdQNameProbe:
		s.sendResponse(w, msg, q, session, "OK")
		if s.debug {
			log.Printf("  qname probe ack (qname char len=%d)", len(q.Name)-1)
		}

	case cmdContentProbe:
		// 原样 echo dataStr 回客户端,客户端逐字节比对发现"哪个字符在路上被改了"。
		// 注意：dataStr 是从 QNAME 解出来的,递归如果做了 0x20 case 随机化、字符替换、
		// 或者把整段截短,这里 echo 出去的就是被改过的版本。客户端用这个做诊断。
		s.sendResponse(w, msg, q, session, dataStr)
		if s.debug {
			log.Printf("  content probe ack (data char len=%d)", len(dataStr))
		}

	case cmdRespSize:
		// dataStr 形如 "<sizeHex>[.<padding>...]"——padding 只是为了把 QNAME 撑到
		// 实测长度,服务端只取首段 4 个 hex。
		head := dataStr
		if dot := strings.Index(head, "."); dot >= 0 {
			head = head[:dot]
		}
		size, err := parseSize(head)
		if err != nil || size <= 0 || size > 2000 {
			s.sendResponse(w, msg, q, session, "ERR")
			return
		}
		if meta.Param == 1 {
			session.mu.Lock()
			session.respTotalBudget = size
			session.mu.Unlock()
			s.sendResponse(w, msg, q, session, "OK")
			if s.debug {
				log.Printf("  commit respTotalBudget = %d", size)
			}
			return
		}
		if q.Qtype == dns.TypeNULL {
			s.sendAndCacheNULL(w, msg, q, session, generateNULLFragSizeProbe(size, s.key))
		} else {
			s.sendAndCacheTXT(w, msg, q, session, encodeDNSSafe(generateFragSizeProbe(size), EncBase32))
		}

	default:
		s.sendResponse(w, msg, q, session, "ERR")
	}
}

// handleData —— 处理数据帧（非控制帧）。
//
// 流程：
//  1. DNS-safe decode → Vigenère decrypt → 拆出 streamID + raw payload。
//  2. 按 seq 判断 isNew：重传去重,不重复 write。
//  3. 把字节 append 到 stream.upBuf,唤醒 writer goroutine。
//  4. 调 handlePollWithAck 把下行 chunk 捎回去。
func (s *DNSServer) handleData(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, session *Session, meta UpMeta, dataStr string) {
	session.mu.Lock()
	enc := session.encoding
	session.lastActive = time.Now()
	session.mu.Unlock()

	decoded, err := decodeDNSSafe(dataStr, enc)
	if err != nil {
		if s.debug {
			log.Printf("  decode error: %v", err)
		}
		msg.Rcode = dns.RcodeFormatError
		w.WriteMsg(msg)
		return
	}
	decoded = vigenereDecrypt(decoded, s.key)

	if len(decoded) < 1 {
		msg.Rcode = dns.RcodeFormatError
		w.WriteMsg(msg)
		return
	}

	streamID := decoded[0]
	tcpData := decoded[1:]

	session.mu.Lock()
	var notifyStreams []*Stream
	deliver := func(frame upFrame) {
		if len(frame.data) == 0 {
			return
		}
		if st, ok := session.streams[frame.sid]; ok && !st.closed && st.conn != nil {
			st.upBuf = append(st.upBuf, frame.data...)
			notifyStreams = append(notifyStreams, st)
		}
	}

	expected := nextSeq(session.upRecvSeq)
	frame := upFrame{sid: streamID, data: tcpData}
	if meta.Seq == expected {
		deliver(frame)
		session.upRecvSeq = meta.Seq
		for {
			next := nextSeq(session.upRecvSeq)
			cached, ok := session.upReorder[next]
			if !ok {
				break
			}
			delete(session.upReorder, next)
			deliver(cached)
			session.upRecvSeq = next
		}
	} else if seqInWindow(meta.Seq, expected, session.window) {
		dataCopy := make([]byte, len(tcpData))
		copy(dataCopy, tcpData)
		session.upReorder[meta.Seq] = upFrame{sid: streamID, data: dataCopy}
		if s.debug {
			log.Printf("  upstream reorder: cached future seq=%d expected=%d ack=%d",
				meta.Seq, expected, session.upRecvSeq)
		}
	} else if meta.Seq == session.upRecvSeq && s.debug {
		log.Printf("  upstream reorder: duplicate seq=%d expected=%d ack=%d",
			meta.Seq, expected, session.upRecvSeq)
	} else if s.debug {
		log.Printf("  upstream reorder: drop old/far seq=%d expected=%d ack=%d",
			meta.Seq, expected, session.upRecvSeq)
	}
	session.mu.Unlock()

	for _, notifyStream := range notifyStreams {
		select {
		case notifyStream.upSig <- struct{}{}:
		default:
		}
	}

	// Data frames carry upstream bytes and also 捎带 ack; they must not be
	// lazy-held. During a large upload the target sends no downstream data for
	// seconds, so holding every data query until lazyTimeout (1s) fills all
	// window slots and caps throughput at roughly window*upPayload bytes/sec.
	// Only pure polls should wait for downstream data; data frames return an
	// empty ack immediately (or carry a downstream chunk if one is ready).
	s.handlePollWithAck(w, msg, q, session, meta.Ack, false)
}

// handlePollWithAck —— 非阻塞下行 chunk 调度（参考 iodine 的 send_chunk_or_dataless）。
//
// 有数据 → 立即回复。无数据 + lazy → 存 pending，等 TCP 数据到达或超时。
// 无数据 + 非 lazy → 立即回空。Handler 从不阻塞。
//
// 解析器重试由 pending 合并（handleDNSRequest 的 id2/from2 路径）和 L1 缓存处理，
// 不再需要 inflight 合流或 lazyHeld 互斥。
func (s *DNSServer) handlePollWithAck(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, session *Session, downAck uint8, allowLazy bool) {
	session.mu.Lock()
	session.lastActive = time.Now()
	released := session.releaseDownAck(downAck)
	if s.debug && len(released) > 0 {
		log.Printf("  down ack=%d released seq=%v flights=%d/%d",
			downAck, released, session.countDownFlights(), session.window)
	}

	// session 已关闭
	if session.closed {
		ack := session.upRecvSeq
		session.mu.Unlock()
		s.sendDownPkt(w, msg, q, session, &DownPkt{
			Ack: ack, Closed: true, LastFrag: true,
		})
		return
	}

	if f := session.oldestDownFlight(); f != nil && time.Since(f.sentAt) >= downRetransmitAfter {
		flight := *f
		f.sentAt = time.Now()
		ack := session.upRecvSeq
		compression := session.compression
		flights := session.countDownFlights()
		window := session.window
		session.mu.Unlock()
		var pkt *DownPkt
		if flight.streamClosed {
			pkt = &DownPkt{Seq: flight.seq, Ack: ack, LastFrag: true, StreamID: flight.sid, StreamClosed: true}
		} else {
			pkt = s.buildDownPkt(flight.chunk, flight.seq, ack, flight.sid, compression)
		}
		if s.debug {
			log.Printf("  down retransmit sid=%d seq=%d len=%d close=%v flights=%d/%d ack=%d",
				flight.sid, flight.seq, len(flight.chunk), flight.streamClosed, flights, window, ack)
		}
		s.sendDownPkt(w, msg, q, session, pkt)
		return
	}

	// 尝试取新数据
	triedNewChunk := false
	if session.countDownFlights() < session.window {
		maxFrag := session.chunkLimitForQName(q.Name)
		sid, chunk := session.getAnyDownChunk(maxFrag)
		triedNewChunk = chunk != nil
		if chunk != nil {
			// 有数据：立即发送
			flight, slot := session.addDownDataFlight(sid, chunk)
			ack := session.upRecvSeq
			compression := session.compression
			flights := session.countDownFlights()
			window := session.window
			session.mu.Unlock()
			if s.debug {
				log.Printf("  down send sid=%d seq=%d len=%d slot=%d flights=%d/%d ack=%d",
					flight.sid, flight.seq, len(flight.chunk), slot, flights, window, ack)
			}
			pkt := s.buildDownPkt(flight.chunk, flight.seq, ack, flight.sid, compression)
			s.sendDownPkt(w, msg, q, session, pkt)
			return
		}
	}

	if !triedNewChunk && session.countDownFlights() < session.window {
		closedSID := session.getClosedStreamToNotify()
		if closedSID > 0 {
			flight, slot := session.addDownCloseFlight(closedSID)
			ack := session.upRecvSeq
			flights := session.countDownFlights()
			window := session.window
			session.mu.Unlock()
			if s.debug {
				log.Printf("  down send close sid=%d seq=%d slot=%d flights=%d/%d ack=%d",
					flight.sid, flight.seq, slot, flights, window, ack)
			}
			s.sendDownPkt(w, msg, q, session, &DownPkt{
				Seq: flight.seq, Ack: ack, LastFrag: true, StreamID: flight.sid, StreamClosed: true,
			})
			return
		}
	}

	// 无新数据可发时,用这个 query 重传最旧未 ack 项。累计 ack 队头阻塞时靠它推进缺口。
	if f := session.oldestDownFlight(); f != nil {
		flight := *f
		f.sentAt = time.Now()
		ack := session.upRecvSeq
		compression := session.compression
		flights := session.countDownFlights()
		window := session.window
		session.mu.Unlock()
		var pkt *DownPkt
		if flight.streamClosed {
			pkt = &DownPkt{Seq: flight.seq, Ack: ack, LastFrag: true, StreamID: flight.sid, StreamClosed: true}
		} else {
			pkt = s.buildDownPkt(flight.chunk, flight.seq, ack, flight.sid, compression)
		}
		if s.debug {
			log.Printf("  down retransmit sid=%d seq=%d len=%d close=%v flights=%d/%d ack=%d",
				flight.sid, flight.seq, len(flight.chunk), flight.streamClosed, flights, window, ack)
		}
		s.sendDownPkt(w, msg, q, session, pkt)
		return
	}

	// 无数据
	if !session.lazyMode || !allowLazy {
		ack := session.upRecvSeq
		session.mu.Unlock()
		s.sendDownPkt(w, msg, q, session, &DownPkt{Ack: ack, LastFrag: true})
		return
	}

	// lazy 模式：存 pending，等 TCP 数据到达或超时。列表长度 capped 到 window。
	var oldPending *pendingQuery
	if len(session.pendingList) >= session.window {
		oldPending = session.popOldestPending()
	}
	p := &pendingQuery{
		w:          w,
		msg:        msg,
		q:          q,
		qnameLower: strings.ToLower(q.Name),
	}
	p.timer = time.AfterFunc(lazyTimeout, func() {
		s.expirePending(session, p)
	})
	session.pendingList = append(session.pendingList, p)
	ack := session.upRecvSeq
	session.mu.Unlock()

	if oldPending != nil {
		s.sendPendingResponse(session, oldPending, &DownPkt{Ack: ack, LastFrag: true})
	}
}

// fulfillPending —— TCP 数据到达时尝试用 pending 查询立即应答。
//
// 由 startTCPReader（数据到达 / 流关闭）和 startTCPWriter（写出错流关闭）调用。
// 无 pending 或无数据则什么都不做，保留 pending 等下次数据或超时。
func (s *DNSServer) fulfillPending(session *Session) {
	session.mu.Lock()
	if len(session.pendingList) == 0 {
		session.mu.Unlock()
		return
	}
	p := session.pendingList[0]

	if session.closed {
		session.removePending(p)
		if p.timer != nil {
			p.timer.Stop()
		}
		ack := session.upRecvSeq
		session.mu.Unlock()
		s.sendPendingResponse(session, p, &DownPkt{Ack: ack, Closed: true, LastFrag: true})
		return
	}

	if session.countDownFlights() >= session.window {
		session.mu.Unlock()
		return
	}

	// 尝试取数据。chunk 上限按当前 pending 查询的 QNAME 长度动态收紧
	// （long-QNAME + 大 rdata 组合是 v4 探测发现的盲区,见 protocol.go 注释）。
	sid, chunk := session.getAnyDownChunk(session.chunkLimitForQName(p.q.Name))
	if chunk == nil {
		// 没有数据块，检查是否有关闭的 stream 需要通知
		closedSID := session.getClosedStreamToNotify()
		if closedSID > 0 {
			session.removePending(p)
			if p.timer != nil {
				p.timer.Stop()
			}
			flight, slot := session.addDownCloseFlight(closedSID)
			ack := session.upRecvSeq
			flights := session.countDownFlights()
			window := session.window
			session.mu.Unlock()
			if s.debug {
				log.Printf("  down send close sid=%d seq=%d slot=%d flights=%d/%d ack=%d",
					flight.sid, flight.seq, slot, flights, window, ack)
			}
			s.sendPendingResponse(session, p, &DownPkt{
				Seq: flight.seq, Ack: ack, LastFrag: true, StreamID: flight.sid, StreamClosed: true,
			})
			return
		}
		// 无数据，保留 pending 继续等
		session.mu.Unlock()
		return
	}

	// 有数据：清 pending + 存 downFlight + 发送
	session.removePending(p)
	if p.timer != nil {
		p.timer.Stop()
	}
	flight, slot := session.addDownDataFlight(sid, chunk)
	ack := session.upRecvSeq
	compression := session.compression
	flights := session.countDownFlights()
	window := session.window
	session.mu.Unlock()

	if s.debug {
		log.Printf("  down send sid=%d seq=%d len=%d slot=%d flights=%d/%d ack=%d",
			flight.sid, flight.seq, len(flight.chunk), slot, flights, window, ack)
	}
	pkt := s.buildDownPkt(flight.chunk, flight.seq, ack, flight.sid, compression)
	s.sendPendingResponse(session, p, pkt)
}

// expirePending —— pending 超时回调（time.AfterFunc）。
// 回空 DownPkt 或 StreamClosed 通知。如果 pending 已被 fulfillPending 或
// 新 poll 替换，则什么都不做。
func (s *DNSServer) expirePending(session *Session, expected *pendingQuery) {
	session.mu.Lock()
	if !session.removePending(expected) {
		// pending 已被替换或已 fulfilled
		session.mu.Unlock()
		return
	}

	if session.closed {
		ack := session.upRecvSeq
		session.mu.Unlock()
		s.sendPendingResponse(session, expected, &DownPkt{Ack: ack, Closed: true, LastFrag: true})
		return
	}

	ack := session.upRecvSeq
	var flight downFlight
	slot := -1
	closedSID := uint8(0)
	if session.countDownFlights() < session.window {
		closedSID = session.getClosedStreamToNotify()
		if closedSID > 0 {
			flight, slot = session.addDownCloseFlight(closedSID)
		}
	}
	flights := session.countDownFlights()
	window := session.window
	session.mu.Unlock()

	if closedSID > 0 {
		if s.debug {
			log.Printf("  down send close sid=%d seq=%d slot=%d flights=%d/%d ack=%d",
				flight.sid, flight.seq, slot, flights, window, ack)
		}
		s.sendPendingResponse(session, expected, &DownPkt{
			Seq: flight.seq, Ack: ack, LastFrag: true, StreamID: flight.sid, StreamClosed: true,
		})
		return
	}
	s.sendPendingResponse(session, expected, &DownPkt{Ack: ack, LastFrag: true})
}

// sendPendingResponse —— 通过 pending 查询发送 DownPkt，含 id2/from2 双发。
//
// w1 走 sendAndCacheXxx（写 L1 缓存），w2 走 sendXxx（只发不缓存）。
// w2 使用自己的 msg 和 question（QNAME 可能有 0x20 差异），保证
// 解析器收到的应答 QNAME 与其查询一致。
func (s *DNSServer) sendPendingResponse(session *Session, p *pendingQuery, pkt *DownPkt) {
	raw := pkt.Encode()
	raw = vigenereEncrypt(raw, s.key)

	if p.q.Qtype == dns.TypeNULL {
		s.sendAndCacheNULL(p.w, p.msg, p.q, session, raw)
		if p.hasW2 && len(p.msg2.Question) > 0 {
			q2 := p.msg2.Question[0]
			s.sendNULL(p.w2, p.msg2, q2, raw)
		}
	} else {
		session.mu.Lock()
		enc := session.encoding
		session.mu.Unlock()
		encoded := encodeDNSSafe(raw, enc)
		s.sendAndCacheTXT(p.w, p.msg, p.q, session, encoded)
		if p.hasW2 && len(p.msg2.Question) > 0 {
			q2 := p.msg2.Question[0]
			s.sendTXT(p.w2, p.msg2, q2, encoded)
		}
	}
}

// buildDownPkt —— 组装 DownPkt（带可选压缩）。
func (s *DNSServer) buildDownPkt(payload []byte, seq, ack, streamID uint8, compress bool) *DownPkt {
	pkt := &DownPkt{
		Seq:      seq,
		Frag:     0,
		LastFrag: true,
		Ack:      ack,
		StreamID: streamID,
		Payload:  payload,
	}
	if compress && len(payload) > 16 {
		if compressed, ok := ZlibCompress(payload); ok {
			pkt.Payload = compressed
			pkt.Compressed = true
		}
	}
	return pkt
}

// sendDownPkt —— 把 DownPkt 编码 + Vigenère + 按 qtype 包成 DNS 应答发出。
// 直接路径（非 pending），用于 handlePollWithAck 有数据立即回的场景。
func (s *DNSServer) sendDownPkt(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, session *Session, pkt *DownPkt) {
	raw := pkt.Encode()
	raw = vigenereEncrypt(raw, s.key)

	if q.Qtype == dns.TypeNULL {
		s.sendAndCacheNULL(w, msg, q, session, raw)
	} else {
		session.mu.Lock()
		enc := session.encoding
		session.mu.Unlock()
		encoded := encodeDNSSafe(raw, enc)
		s.sendAndCacheTXT(w, msg, q, session, encoded)
	}
}

// sendTXT —— 真正写 TXT 应答。TXT 记录单字符串上限是 255 字节,长内容必须切段。
func (s *DNSServer) sendTXT(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, text string) {
	var chunks []string
	for i := 0; i < len(text); i += 254 {
		end := i + 254
		if end > len(text) {
			end = len(text)
		}
		chunks = append(chunks, text[i:end])
	}
	if len(chunks) == 0 {
		chunks = []string{""}
	}
	msg.Answer = append(msg.Answer, &dns.TXT{
		Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0},
		Txt: chunks,
	})
	msg.Authoritative = true
	w.WriteMsg(msg)
}

// sendNULL —— 写 NULL 应答。
func (s *DNSServer) sendNULL(w dns.ResponseWriter, msg *dns.Msg, q dns.Question, data []byte) {
	msg.Answer = append(msg.Answer, &dns.NULL{
		Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNULL, Class: dns.ClassINET, Ttl: 0},
		Data: string(data),
	})
	msg.Authoritative = true
	w.WriteMsg(msg)
}

// handleStandardQuery —— NS 委派模式下,父域递归过来探测我们权威性时用。
func (s *DNSServer) handleStandardQuery(w dns.ResponseWriter, r *dns.Msg, msg *dns.Msg, question dns.Question) {
	qname := question.Name
	if s.debug {
		log.Printf("Standard query: %s type %d", qname, question.Qtype)
	}

	switch question.Qtype {
	case dns.TypeSOA:
		msg.Answer = append(msg.Answer, &dns.SOA{
			Hdr:     dns.RR_Header{Name: qname, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
			Ns:      "ns1." + s.parentDomain + ".",
			Mbox:    "admin." + s.parentDomain + ".",
			Serial:  2024010101,
			Refresh: 3600,
			Retry:   900,
			Expire:  86400,
			Minttl:  300,
		})
	case dns.TypeNS:
		msg.Answer = append(msg.Answer, &dns.NS{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
			Ns:  "ns1." + s.parentDomain + ".",
		})
	case dns.TypeA:
		addr := w.LocalAddr().String()
		host, _, _ := net.SplitHostPort(addr)
		ip := net.ParseIP(host)
		if ip != nil && ip.To4() != nil {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   ip.To4(),
			})
		}
	default:
		msg.Rcode = dns.RcodeSuccess
	}
	msg.Authoritative = true
	w.WriteMsg(msg)
}

// cleanupSessions —— 后台定期回收 idle / 已关闭 session。
func (s *DNSServer) cleanupSessions(quit <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-quit:
			return
		case <-ticker.C:
			s.mu.Lock()
			now := time.Now()
			for id, session := range s.sessions {
				if session.IsClosed() || now.Sub(session.lastActive) > 5*time.Minute {
					if s.debug {
						log.Printf("Cleanup session %s", id)
					}
					session.Close()
					delete(s.sessions, id)
				}
			}
			s.mu.Unlock()
		}
	}
}
