package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mrzq-byte/morphd/pkg/config"
	"github.com/mrzq-byte/morphd/pkg/eval"
	"github.com/mrzq-byte/morphd/pkg/mux"
	"github.com/mrzq-byte/morphd/pkg/netguard"
	"github.com/mrzq-byte/morphd/pkg/profiler"
	"github.com/mrzq-byte/morphd/pkg/realityx"
	"github.com/mrzq-byte/morphd/pkg/shaper"
	"github.com/mrzq-byte/morphd/pkg/xrayadapter"
)

const version = "v0.5.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Printf("morphd %s\n", version)
	case "keygen":
		cmdKeygen()
	case "probe":
		cmdProbe(os.Args[2:])
	case "server":
		cmdServer(os.Args[2:])
	case "client":
		cmdClient(os.Args[2:])
	case "eval":
		cmdEval(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Printf("morphd %s - SNI-adaptive traffic shaping transport over REALITY\n", version)
	fmt.Println("Subcommands:")
	fmt.Println("  version  Print version")
	fmt.Println("  keygen   Generate X25519 REALITY keys, ShortId, and MorphSeed")
	fmt.Println("  probe    Probe live target SNI with uTLS Chrome and export SNIProfile JSON")
	fmt.Println("  server   Run REALITY + SNI-Morph tunnel server (supports -c config.json)")
	fmt.Println("  client   Run REALITY + SNI-Morph SOCKS5 TCP/UDP client (supports -c config.json)")
	fmt.Println("  eval     Run quantitative side-channel evaluation against live SNI")
}

func cmdKeygen() {
	priv, pub, sid, err := realityx.GenerateKeys()
	if err != nil {
		log.Fatalf("keygen failed: %v", err)
	}
	var seed [16]byte
	_, _ = rand.Read(seed[:])
	out := map[string]string{
		"privateKey": priv,
		"publicKey":  pub,
		"shortId":    sid,
		"morphSeed":  hex.EncodeToString(seed[:]),
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

func cmdProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	sni := fs.String("sni", "www.apple.com", "Target SNI")
	dest := fs.String("dest", "www.apple.com:443", "Target dest host:port")
	rounds := fs.Int("rounds", 3, "Number of uTLS Chrome HTTP/2 browse rounds")
	out := fs.String("out", "sni_profile.json", "Output SNIProfile JSON path")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	prof, err := profiler.ProbeSNI(ctx, *dest, *sni, *rounds)
	if err != nil {
		log.Fatalf("probe failed: %v", err)
	}
	if err := prof.SaveJSON(*out); err != nil {
		log.Fatalf("save profile failed: %v", err)
	}
	fmt.Printf("Saved %s (ALPN=%s, Tickets=%v, BootstrapC2S=%v, BootstrapS2C=%v, TTFB_p50=%.2fms)\n",
		*out, prof.ALPN, prof.PostHandshakeTickets, prof.BootstrapC2S, prof.BootstrapS2C, prof.TTFBMs.P50)
}

func cmdServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	var cfgPath string
	fs.StringVar(&cfgPath, "c", "", "Optional JSON config file path")
	fs.StringVar(&cfgPath, "config", "", "Optional JSON config file path")
	listen := fs.String("listen", "127.0.0.1:8443", "Listen address")
	dest := fs.String("dest", "www.apple.com:443", "REALITY fallback dest host:port")
	sni := fs.String("sni", "www.apple.com", "Allowed SNI")
	priv := fs.String("priv", "", "REALITY X25519 private key (hex)")
	sid := fs.String("short-id", "", "REALITY ShortId (hex)")
	morphSeed := fs.String("morph-seed", "", "Optional MorphSeed (hex)")
	modeStr := fs.String("mode", "sni-adaptive", "Shaper mode: passthru | sni-adaptive | sni-strict")
	profPath := fs.String("profile", "", "Optional SNIProfile JSON path (if empty, probes live or uses Apple default)")
	reqAuth := fs.Bool("require-auth", true, "Require inner HMAC-authenticated FrameAUTH session header")
	allowPriv := fs.Bool("allow-private", false, "Allow dialing loopback/private/CGNAT destinations from server")
	show := fs.Bool("show", false, "Print REALITY debug logs")
	_ = fs.Parse(args)

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	if cfgPath != "" {
		cfg, err := config.LoadServerConfig(cfgPath)
		if err != nil {
			log.Fatalf("load server config %s failed: %v", cfgPath, err)
		}
		if !visited["listen"] && cfg.Listen != "" {
			*listen = cfg.Listen
		}
		if !visited["dest"] && cfg.Dest != "" {
			*dest = cfg.Dest
		}
		if !visited["sni"] && cfg.SNI != "" {
			*sni = cfg.SNI
		}
		if !visited["priv"] && cfg.PrivateKey != "" {
			*priv = cfg.PrivateKey
		}
		if !visited["short-id"] && cfg.ShortId != "" {
			*sid = cfg.ShortId
		}
		if !visited["morph-seed"] && cfg.MorphSeed != "" {
			*morphSeed = cfg.MorphSeed
		}
		if !visited["mode"] && cfg.Mode != "" {
			*modeStr = cfg.Mode
		}
		if !visited["profile"] && cfg.Profile != "" {
			*profPath = cfg.Profile
		}
		if !visited["require-auth"] && cfg.RequireAuth != nil {
			*reqAuth = *cfg.RequireAuth
		}
		if !visited["allow-private"] && cfg.AllowPrivate != nil {
			*allowPriv = *cfg.AllowPrivate
		}
		if !visited["show"] {
			*show = cfg.Show
		}
	}

	if *priv == "" {
		log.Fatal("server requires -priv (or private_key in config)")
	}

	prof := loadOrProbeProfile(*profPath, *dest, *sni)
	opts := xrayadapter.Options{
		REALITY: realityx.Config{
			Dest:       *dest,
			ServerName: *sni,
			PrivateKey: *priv,
			ShortId:    *sid,
			MorphSeed:  *morphSeed,
			Show:       *show,
		},
		Profile:     prof,
		Mode:        shaper.ParseMode(*modeStr),
		RequireAuth: *reqAuth,
	}

	ln, err := xrayadapter.Listen(*listen, opts)
	if err != nil {
		log.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	log.Printf("morphd %s server listening on %s (sni=%s, dest=%s, mode=%s, auth=%v, allowPrivate=%v)",
		version, ln.Addr(), *sni, *dest, opts.Mode, *reqAuth, *allowPriv)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		sess, err := ln.AcceptSession(ctx)
		if err != nil {
			return
		}
		go handleServerSession(ctx, sess, *allowPriv)
	}
}

func handleServerSession(ctx context.Context, sess *mux.Session, allowPrivate bool) {
	defer sess.Close()
	for {
		res, err := sess.AcceptStreamResult()
		if err != nil {
			return
		}
		if res.IsUDP {
			go handleServerUDPStream(ctx, res.Stream, allowPrivate)
			continue
		}
		go func(stream *mux.Stream, addr string) {
			defer stream.Close()
			if addr == "" {
				return
			}
			up, err := netguard.DialSafeTCP(ctx, addr, 10*time.Second, allowPrivate)
			if err != nil {
				return
			}
			defer up.Close()
			relayBiDir(stream, up)
		}(res.Stream, res.TargetAddr)
	}
}

func cmdClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	var cfgPath string
	fs.StringVar(&cfgPath, "c", "", "Optional JSON config file path")
	fs.StringVar(&cfgPath, "config", "", "Optional JSON config file path")
	server := fs.String("server", "127.0.0.1:8443", "morphd server address")
	socksAddr := fs.String("socks", "127.0.0.1:10808", "Local SOCKS5 listen address")
	sni := fs.String("sni", "www.apple.com", "REALITY SNI")
	dest := fs.String("dest", "www.apple.com:443", "SNI dest for auto-profile if -profile not provided")
	pub := fs.String("pub", "", "REALITY X25519 public key (hex)")
	sid := fs.String("short-id", "", "REALITY ShortId (hex)")
	morphSeed := fs.String("morph-seed", "", "Optional MorphSeed (hex)")
	modeStr := fs.String("mode", "sni-adaptive", "Shaper mode: passthru | sni-adaptive | sni-strict")
	fpStr := fs.String("fp", "chrome", "uTLS ClientHello fingerprint: chrome | firefox | safari | ios | edge | randomized")
	profPath := fs.String("profile", "", "Optional SNIProfile JSON path")
	maxConns := fs.Int("max-conns", 2, "Max pooled REALITY sessions")
	_ = fs.Parse(args)

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	if cfgPath != "" {
		cfg, err := config.LoadClientConfig(cfgPath)
		if err != nil {
			log.Fatalf("load client config %s failed: %v", cfgPath, err)
		}
		if !visited["server"] && cfg.Server != "" {
			*server = cfg.Server
		}
		if !visited["socks"] && cfg.Socks != "" {
			*socksAddr = cfg.Socks
		}
		if !visited["sni"] && cfg.SNI != "" {
			*sni = cfg.SNI
		}
		if !visited["dest"] && cfg.Dest != "" {
			*dest = cfg.Dest
		}
		if !visited["pub"] && cfg.PublicKey != "" {
			*pub = cfg.PublicKey
		}
		if !visited["short-id"] && cfg.ShortId != "" {
			*sid = cfg.ShortId
		}
		if !visited["morph-seed"] && cfg.MorphSeed != "" {
			*morphSeed = cfg.MorphSeed
		}
		if !visited["mode"] && cfg.Mode != "" {
			*modeStr = cfg.Mode
		}
		if !visited["profile"] && cfg.Profile != "" {
			*profPath = cfg.Profile
		}
		if !visited["max-conns"] && cfg.MaxConns > 0 {
			*maxConns = cfg.MaxConns
		}
	}

	if *pub == "" {
		log.Fatal("client requires -pub (or public_key in config)")
	}

	prof := loadOrProbeProfile(*profPath, *dest, *sni)
	dialer, err := xrayadapter.NewDialer(*server, xrayadapter.Options{
		REALITY: realityx.Config{
			Dest:        *dest,
			ServerName:  *sni,
			PublicKey:   *pub,
			ShortId:     *sid,
			MorphSeed:   *morphSeed,
			Fingerprint: *fpStr,
		},
		Profile:  prof,
		Mode:     shaper.ParseMode(*modeStr),
		MaxConns: *maxConns,
	})
	if err != nil {
		log.Fatalf("dialer init failed: %v", err)
	}
	defer dialer.Close()

	ln, err := net.Listen("tcp", *socksAddr)
	if err != nil {
		log.Fatalf("socks listen failed: %v", err)
	}
	defer ln.Close()
	log.Printf("morphd %s SOCKS5 (TCP+UDP) listening on %s -> server %s (sni=%s, mode=%s)",
		version, ln.Addr(), *server, *sni, *modeStr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleSOCKS5(ctx, c, dialer)
	}
}

const (
	relayIdleTimeout          = 5 * time.Minute
	relayHalfCloseIdleTimeout = 30 * time.Second
)

func relayBiDir(a, b net.Conn) {
	relayBiDirTimeout(a, b, relayIdleTimeout, relayHalfCloseIdleTimeout)
}

func relayBiDirTimeout(a, b net.Conn, idle, halfIdle time.Duration) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var halfClosed atomic.Bool

	done := make(chan struct{})
	tickInterval := halfIdle / 4
	if tickInterval < 50*time.Millisecond {
		tickInterval = 50 * time.Millisecond
	}
	if tickInterval > 5*time.Second {
		tickInterval = 5 * time.Second
	}

	go func() {
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				limit := idle
				if halfClosed.Load() {
					limit = halfIdle
				}
				if time.Since(time.Unix(0, last.Load())) > limit {
					_ = a.Close()
					_ = b.Close()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				last.Store(time.Now().UnixNano())
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
				last.Store(time.Now().UnixNano())
			}
			if err != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		halfClosed.Store(true)
	}
	go copySide(a, b)
	go copySide(b, a)
	wg.Wait()
	close(done)
}

func cmdEval(args []string) {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	sni := fs.String("sni", "www.apple.com", "Target SNI")
	dest := fs.String("dest", "www.apple.com:443", "Target dest host:port")
	out := fs.String("out", "EVALUATION.md", "Output Markdown report path")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rep, err := eval.RunEvaluation(ctx, *dest, *sni)
	if err != nil {
		log.Fatalf("eval failed: %v", err)
	}
	md := rep.FormatMarkdown()
	if *out != "" {
		if err := os.WriteFile(*out, []byte(md), 0644); err != nil {
			log.Fatalf("write %s failed: %v", *out, err)
		}
	}
	fmt.Println(md)
}

func loadOrProbeProfile(path, dest, sni string) *profiler.SNIProfile {
	if path != "" {
		if prof, err := profiler.LoadProfileJSON(path); err == nil {
			return prof
		} else {
			log.Printf("warning: failed to load profile %s (%v), probing live...", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if prof, err := profiler.ProbeSNI(ctx, dest, sni, 2); err == nil {
		return prof
	} else {
		log.Printf("warning: live probe of %s failed (%v), falling back to generic HTTPS profile for %s", dest, err, sni)
	}
	return profiler.DefaultHTTPSProfile(sni, dest)
}
