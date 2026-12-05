package main

import (
	"io"
	"log"
	"net"
	"os"
	"time"
)

// 独立调试：复刻 wincore upstreamConnect 与 mockNode 的协议交互，逐字节打印。

func rf(c net.Conn, p []byte) error {
	_, err := io.ReadFull(c, p)
	if err != nil {
		log.Printf("[DEBUG] ReadFull(%d) err=%v", len(p), err)
	}
	return err
}

func main() {
	// echo 服务器
	eln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := eln.Accept()
			if err != nil {
				return
			}
			log.Printf("[echo] accept from %s", c.RemoteAddr())
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						log.Printf("[echo] got %d bytes: % x", n, buf[:n])
						c.Write(buf[:n])
					}
					if err != nil {
						log.Printf("[echo] close err=%v", err)
						return
					}
				}
			}(c)
		}
	}()
	echoAddr := eln.Addr().String()
	log.Printf("[main] echo addr=%s", echoAddr)

	// mock 节点
	mln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			conn, err := mln.Accept()
			if err != nil {
				return
			}
			log.Printf("[mock] accept from %s", conn.RemoteAddr())
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				if rf(conn, buf[:3]) != nil {
					log.Printf("[mock] greeting read fail")
					return
				}
				log.Printf("[mock] greeting: % x", buf[:3])
				if buf[1] == 0 {
					conn.Write([]byte{0x05, 0x00})
					return
				}
				conn.Write([]byte{0x05, 0x02})
				if rf(conn, buf[:2]) != nil {
					log.Printf("[mock] auth ver read fail")
					return
				}
				log.Printf("[mock] auth ver+len: % x", buf[:2])
				ul := int(buf[1])
				if ul == 0 || ul > 255 || rf(conn, buf[:ul]) != nil {
					log.Printf("[mock] user read fail ul=%d", ul)
					return
				}
				user := string(buf[:ul])
				if rf(conn, buf[:1]) != nil {
					log.Printf("[mock] plen read fail")
					return
				}
				pl := int(buf[0])
				if pl > 255 || rf(conn, buf[:pl]) != nil {
					log.Printf("[mock] pass read fail pl=%d", pl)
					return
				}
				pass := string(buf[:pl])
				log.Printf("[mock] user=%q pass=%q", user, pass)
				if user != "u1" || pass != "p1" {
					conn.Write([]byte{0x01, 0x01})
					log.Printf("[mock] auth reject")
					return
				}
				conn.Write([]byte{0x01, 0x00})
				log.Printf("[mock] auth ok sent")
				// connectPhase
				if rf(conn, buf[:5]) != nil {
					log.Printf("[mock] connect hdr read fail")
					return
				}
				log.Printf("[mock] connect hdr: % x", buf[:5])
				if buf[0] != 0x05 || buf[1] != 0x01 {
					log.Printf("[mock] connect ver/cmd bad")
					return
				}
				switch buf[4] {
				case 0x01:
					if rf(conn, buf[:5]) != nil {
						log.Printf("[mock] v4 read fail")
						return
					}
					log.Printf("[mock] v4+port: % x", buf[:5])
				case 0x03:
					if rf(conn, buf[:1]) != nil {
						log.Printf("[mock] dom len read fail")
						return
					}
					l := int(buf[0])
					if rf(conn, buf[:l+2]) != nil {
						log.Printf("[mock] dom read fail l=%d", l)
						return
					}
					log.Printf("[mock] dom=%q port=% x", string(buf[1:l+1]), buf[l+1:l+3])
				case 0x04:
					if rf(conn, buf[:18]) != nil {
						log.Printf("[mock] v6 read fail")
						return
					}
					log.Printf("[mock] v6+port: % x", buf[:18])
				default:
					log.Printf("[mock] atyp bad: 0x%02x", buf[4])
					return
				}
				log.Printf("[mock] dialing target=%s", echoAddr)
				up, err := net.Dial("tcp", echoAddr)
				if err != nil {
					log.Printf("[mock] DIAL FAIL: %v", err)
					conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				log.Printf("[mock] dial ok, sending success reply")
				conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				done := make(chan struct{}, 2)
				go func() { io.Copy(up, conn); done <- struct{}{} }()
				go func() { io.Copy(conn, up); done <- struct{}{} }()
				<-done
				log.Printf("[mock] relay done")
			}(conn)
		}
	}()
	nodeAddr := mln.Addr().String()
	log.Printf("[main] mock addr=%s", nodeAddr)

	// 客户端（复刻 upstreamConnect）
	log.Printf("[main] === client: dial mock ===")
	conn, err := net.DialTimeout("tcp", nodeAddr, 8*time.Second)
	if err != nil {
		log.Printf("[main] client dial fail: %v", err)
		os.Exit(1)
	}
	defer conn.Close()
	hdr := make([]byte, 2)

	log.Printf("[main] client: send greeting % x", []byte{0x05, 0x01, 0x01})
	conn.Write([]byte{0x05, 0x01, 0x01})
	if rf(conn, hdr) != nil {
		log.Printf("[main] client greeting read fail")
		os.Exit(1)
	}
	log.Printf("[main] client greeting reply: % x", hdr)
	if hdr[1] == 0x02 {
		user := "u1"
		pass := "p1"
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		log.Printf("[main] client: send auth % x", auth)
		conn.Write(auth)
		if rf(conn, hdr) != nil {
			log.Printf("[main] client auth read fail")
			os.Exit(1)
		}
		log.Printf("[main] client auth reply: % x", hdr)
	}

	// CONNECT（复刻：target=127.0.0.1 → ParseIP → v4）
	target := "127.0.0.1"
	port := 8080
	msg := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(target); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			msg = append(msg, 0x01)
			msg = append(msg, v4...)
		} else {
			msg = append(msg, 0x04)
			msg = append(msg, ip.To16()...)
		}
	} else {
		msg = append(msg, 0x03, byte(len(target)))
		msg = append(msg, target...)
	}
	msg = append(msg, byte(port>>8), byte(port))
	log.Printf("[main] client: send CONNECT % x (len=%d)", msg, len(msg))
	conn.Write(msg)

	log.Printf("[main] client: read CONNECT reply...")
	if rf(conn, hdr) != nil {
		log.Printf("[main] client CONNECT reply read FAIL, stale hdr=% x", hdr)
		os.Exit(1)
	}
	log.Printf("[main] client CONNECT reply hdr: % x", hdr)
	if hdr[1] != 0x00 {
		log.Printf("[main] CONNECT refused rep=%d", hdr[1])
		os.Exit(1)
	}
	log.Printf("[main] === SUCCESS: CONNECT accepted ===")
}
