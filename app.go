package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	port       string
	password   string
	rootDir    string
	cleanStart bool
	duration   string
)

// genPassword 生成 12 位随机字母数字密码
func genPassword(n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			log.Fatal(err)
		}
		b[i] = chars[idx.Int64()]
	}
	return string(b)
}

// checkAuth 校验 Basic Auth，只比对密码，用户名随意
func checkAuth(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="File Share"`)
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return false
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		http.Error(w, "Bad auth header", http.StatusUnauthorized)
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		http.Error(w, "Bad base64", http.StatusUnauthorized)
		return false
	}
	cred := string(decoded)
	idx := strings.IndexByte(cred, ':')
	if idx < 0 {
		http.Error(w, "Bad credentials", http.StatusUnauthorized)
		return false
	}
	gotPass := cred[idx+1:]
	if subtle.ConstantTimeCompare([]byte(gotPass), []byte(password)) != 1 {
		http.Error(w, "Wrong password", http.StatusUnauthorized)
		return false
	}
	return true
}

// safePath 防止路径穿越
func safePath(urlPath string) (string, bool) {
	clean := filepath.Clean("/" + urlPath)
	full := filepath.Join(rootDir, clean)
	cleanRoot := filepath.Clean(rootDir)
	if full != cleanRoot && !strings.HasPrefix(full, cleanRoot+string(os.PathSeparator)) {
		return "", false
	}
	return full, true
}

// handler 总入口
func handler(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(w, r) {
		return
	}
	switch {
	case r.URL.Path == "/" && r.Method == http.MethodGet:
		serveIndex(w, r)
	case r.URL.Path == "/upload" && r.Method == http.MethodPost:
		handleUpload(w, r)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		handleDownload(w, r)
	case r.Method == http.MethodPut:
		handlePut(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// serveIndex 首页：上传表单 + 文件列表
func serveIndex(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		http.Error(w, "Read dir failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<!DOCTYPE html><html><head><meta charset="utf-8">
<title>File Share</title>
<style>
body{font-family:sans-serif;max-width:800px;margin:40px auto;padding:0 20px}
table{width:100%;border-collapse:collapse;margin-top:20px}
td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left}
#bar{height:20px;background:#4caf50;width:0;transition:width .2s}
#prog{background:#eee;width:100%;margin-top:10px}
</style></head><body>
<h2>文件上传 / 下载</h2>
<form id="f">
<input type="file" id="file" multiple required>
<button type="submit">上传</button>
</form>
<div id="prog" style="display:none"><div id="bar"></div></div>
<p id="msg"></p>
<h3>已上传文件</h3>
<table><tr><th>文件名</th><th>大小</th><th>操作</th></tr>`)

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, _ := e.Info()
		name := html.EscapeString(e.Name())
		fmt.Fprintf(w, `<tr><td>%s</td><td>%d</td>
<td><a href="/files/%s" download>下载</a></td></tr>`,
			name, info.Size(), name)
	}
	fmt.Fprint(w, `</table>
<script>
const form=document.getElementById('f');
const fileInput=document.getElementById('file');
const bar=document.getElementById('bar');
const prog=document.getElementById('prog');
const msg=document.getElementById('msg');
form.onsubmit=async(e)=>{
  e.preventDefault();
  if(!fileInput.files.length)return;
  prog.style.display='block';
  for(const file of fileInput.files){
    msg.textContent='正在上传: '+file.name;
    bar.style.width='0';
    await new Promise((resolve,reject)=>{
      const xhr=new XMLHttpRequest();
      xhr.open('POST','/upload?name='+encodeURIComponent(file.name));
      xhr.upload.onprogress=(ev)=>{
        if(ev.lengthComputable)bar.style.width=(ev.loaded/ev.total*100)+'%';
      };
      xhr.onload=()=>xhr.status>=200&&xhr.status<300?resolve():reject(new Error('HTTP '+xhr.status));
      xhr.onerror=()=>reject(new Error('network error'));
      xhr.send(file);
    }).catch(err=>{msg.textContent='上传失败: '+err.message;});
  }
  msg.textContent='全部上传完成';
  setTimeout(()=>location.reload(),800);
};
</script></body></html>`)
}

// handleUpload 处理 POST /upload?name=xxx，直接请求体流式写文件
// 注意：前端用 XHR 直接把 file 作为 body 发送（非 multipart），服务端无需解析 multipart，最简单高效
func handleUpload(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "missing name", http.StatusBadRequest)
		return
	}
	// 只取 basename，防止路径穿越
	name = filepath.Base(name)
	if name == "." || name == "/" || name == "" {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	full := filepath.Join(rootDir, name)
	f, err := os.Create(full)
	if err != nil {
		http.Error(w, "create failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	written, err := io.Copy(f, r.Body)
	if err != nil {
		http.Error(w, "write failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	log.Printf("Uploaded %s (%d bytes)", full, written)
	fmt.Fprintf(w, "OK %d\n", written)
}

// handlePut 支持 curl -T 命令行上传
func handlePut(w http.ResponseWriter, r *http.Request) {
	full, ok := safePath(r.URL.Path)
	if !ok {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		http.Error(w, "mkdir failed", http.StatusInternalServerError)
		return
	}
	f, err := os.Create(full)
	if err != nil {
		http.Error(w, "create failed", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	written, err := io.Copy(f, r.Body)
	if err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	log.Printf("PUT %s (%d bytes)", full, written)
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintf(w, "Saved %d bytes\n", written)
}

// handleDownload GET /files/xxx 下载文件，支持 Range 断点续传
func handleDownload(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	var rel string
	if strings.HasPrefix(p, "/files/") {
		rel = strings.TrimPrefix(p, "/files/")
	} else if p == "/" {
		// 首页已在 handler 里拦截，理论上到不了这里
		http.Redirect(w, r, "/", http.StatusFound)
		return
	} else {
		rel = strings.TrimPrefix(p, "/")
	}
	// 解码 URL 中的 %xx
	full, ok := safePath("/" + rel)
	if !ok {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	// ServeFile 自动处理 Range / Content-Disposition 等
	http.ServeFile(w, r, full)
}

// detectIP 探测本机对外可访问的 IP 地址。
// 优先返回非回环的局域网 IPv4 地址；找不到则回退为回环地址（127.0.0.1）。
func detectIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	var loopback string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipNet.IP
		if ip.IsLoopback() {
			if loopback == "" {
				loopback = ip.String()
			}
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	if loopback != "" {
		return loopback
	}
	return "127.0.0.1"
}

func main() {
	log.SetFlags(log.Ltime)
	flag.StringVar(&port, "port", "21006", "listen port")
	flag.StringVar(&password, "pass", "", "access password (empty = auto-generate)")
	flag.StringVar(&rootDir, "root", "/tmp/share", "root directory to serve")
	flag.BoolVar(&cleanStart, "clean", false, "clean the root directory on startup")
	flag.StringVar(&duration, "duration", "5h", "auto-stop after this duration (0 = run forever)")
	flag.Parse()

	if password == "" {
		password = genPassword(32)
	}

	abs, err := filepath.Abs(rootDir)
	if err != nil {
		log.Fatal(err)
	}
	rootDir = abs
	if err := os.MkdirAll(rootDir, 0755); err != nil {
		log.Fatal(err)
	}

	// cleanStart 时清空根目录内容（保留目录本身）
	if cleanStart {
		entries, err := os.ReadDir(rootDir)
		if err != nil {
			log.Printf("clean: read dir %s failed: %v", rootDir, err)
		} else {
			for _, e := range entries {
				if err := os.RemoveAll(filepath.Join(rootDir, e.Name())); err != nil {
					log.Printf("clean: remove %s failed: %v", e.Name(), err)
				}
			}
			log.Printf("cleaned root dir: %s", rootDir)
		}
	}

	log.Printf("app started")
	// 自动探测本机对外 IP：优先读取局域网地址，找不到再回退为 <server-ip> 占位符
	ip := detectIP()
	if ip == "" {
		log.Printf("address: http://<server-ip>:%s", port)
		log.Printf("browse/download:  http://<server-ip>:%s/", port)
		log.Printf("download: curl -u user:%s -O http://<server-ip>:%s/files/<file>", password, port)
		log.Printf("upload:   curl -u user:%s -T <file> http://<server-ip>:%s/<name>", password, port)
	} else {
		log.Printf("address: http://%s:%s", ip, port)
		log.Printf("browse/download:  http://%s:%s/", ip, port)
		log.Printf("download: curl -u user:%s -O http://%s:%s/files/<file>", password, ip, port)
		log.Printf("upload:   curl -u user:%s -T <file> http://%s:%s/<name>", password, ip, port)
	}
	log.Printf("username: any (e.g. user)")
	log.Printf("password: %s", password)
	log.Printf("root: %s", rootDir)
	log.Printf("--- usage examples ---")

	srv := &http.Server{
		Addr:           ":" + port,
		Handler:        http.HandlerFunc(handler),
		MaxHeaderBytes: 1 << 20,
	}

	// 解析时长，d=0 表示一直运行
	var d time.Duration
	if duration != "" && duration != "0" {
		var err error
		d, err = time.ParseDuration(duration)
		if err != nil {
			log.Fatalf("invalid -duration %q: %v", duration, err)
		}
		if d <= 0 {
			log.Fatalf("invalid -duration %q: must be positive", duration)
		}
	}

	done := make(chan struct{})
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	if d > 0 {
		log.Printf("auto-stop after %s", d)
		go func() {
			<-time.After(d)
			log.Printf("duration %s reached, shutting down...", d)
			close(done)
		}()
	}

	<-done
	if err := srv.Close(); err != nil {
		log.Printf("shutdown: %v", err)
	}
	log.Printf("stopped")
}
