package httpapi

import (
	"context"
	"encoding/json"
	"github.com/gofiber/contrib/v3/websocket"
	"github.com/gofiber/fiber/v3"
	"mision-sucre/server/internal/auth"
	"strconv"
	"time"
)

type notification struct {
	ID        int64      `json:"id"`
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	Href      string     `json:"href"`
	CreatedAt time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at"`
}
type notificationFeed struct {
	Items  []notification `json:"items"`
	Unread int            `json:"unread"`
}

func (h *loginHandler) notificationFeed(ctx context.Context, user, role string) (notificationFeed, error) {
	feed := notificationFeed{Items: []notification{}}
	// One snapshot prevents contradictory count/list under concurrent read marking.
	rows, err := h.db.Query(ctx, `SELECT id,kind,title,body,href,created_at,read_at,(SELECT count(*) FROM user_notifications WHERE user_id=$1 AND role_name=$2 AND read_at IS NULL) FROM user_notifications WHERE user_id=$1 AND role_name=$2 ORDER BY id DESC LIMIT 30`, user, role)
	if err != nil {
		return feed, err
	}
	defer rows.Close()
	for rows.Next() {
		var n notification
		if err := rows.Scan(&n.ID, &n.Kind, &n.Title, &n.Body, &n.Href, &n.CreatedAt, &n.ReadAt, &feed.Unread); err != nil {
			return feed, err
		}
		feed.Items = append(feed.Items, n)
	}
	return feed, rows.Err()
}
func (h *loginHandler) registerNotifications(app *fiber.App, session fiber.Handler) {
	app.Get("/api/v1/me/notifications", session, h.listNotifications)
	app.Put("/api/v1/me/notifications/:id/read", session, h.readNotification)
	app.Get("/api/v1/me/notifications/socket", session, func(c fiber.Ctx) error {
		allowed := false
		for _, origin := range h.cfg.Origins {
			if c.Get("Origin") == origin {
				allowed = true
			}
		}
		if !allowed {
			return fiber.ErrForbidden
		}
		if !websocket.IsWebSocketUpgrade(c) {
			return fiber.ErrUpgradeRequired
		}
		claims := *auth.CurrentClaims(c)
		c.Locals("notification-session", claims)
		return c.Next()
	}, websocket.New(h.notificationSocket, websocket.Config{Origins: h.cfg.Origins, HandshakeTimeout: 5 * time.Second}))
}
func (h *loginHandler) listNotifications(c fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	claims := auth.CurrentClaims(c)
	feed, err := h.notificationFeed(ctx, claims.Subject, claims.Role)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	return c.JSON(fiber.Map{"data": feed})
}
func (h *loginHandler) readNotification(c fiber.Ctx) error {
	id, err := strconv.ParseInt(c.Params("id"), 10, 64)
	if err != nil || id < 1 {
		return fiber.ErrNotFound
	}
	claims := auth.CurrentClaims(c)
	ctx, cancel := context.WithTimeout(c.Context(), 5*time.Second)
	defer cancel()
	tag, err := h.db.Exec(ctx, `UPDATE user_notifications SET read_at=COALESCE(read_at,now()) WHERE id=$1 AND user_id=$2 AND role_name=$3`, id, claims.Subject, claims.Role)
	if err != nil {
		return fiber.ErrServiceUnavailable
	}
	if tag.RowsAffected() != 1 {
		return fiber.ErrNotFound
	}
	return c.SendStatus(204)
}
func (h *loginHandler) socketSessionValid(ctx context.Context, claims auth.Claims) bool {
	if claims.ExpiresAt == nil || time.Now().After(claims.ExpiresAt.Time) {
		return false
	}
	var valid bool
	err := h.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM auth_sessions s JOIN auth_users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.active AND COALESCE(s.selected_role,'choose_profile')=$3 AND (s.selected_role IS NULL OR EXISTS(SELECT 1 FROM auth_user_roles r WHERE r.user_id=u.id AND r.role_name=s.selected_role)))`, claims.ID, claims.Subject, claims.Role).Scan(&valid)
	return err == nil && valid
}
func (h *loginHandler) notificationSocket(conn *websocket.Conn) {
	defer conn.Close()
	claims, ok := conn.Locals("notification-session").(auth.Claims)
	if !ok {
		return
	}
	h.socketMu.Lock()
	if h.socketCounts == nil {
		h.socketCounts = map[string]int{}
	}
	if h.socketCounts[claims.ID] >= h.cfg.NotificationMaxConnections {
		h.socketMu.Unlock()
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1008, "Límite de conexiones"), time.Now().Add(time.Second))
		return
	}
	h.socketCounts[claims.ID]++
	h.socketMu.Unlock()
	defer func() {
		h.socketMu.Lock()
		defer h.socketMu.Unlock()
		h.socketCounts[claims.ID]--
		if h.socketCounts[claims.ID] == 0 {
			delete(h.socketCounts, claims.ID)
		}
	}()
	conn.SetReadLimit(1024)
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(60 * time.Second)) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
	ticker := time.NewTicker(h.cfg.NotificationPollInterval)
	defer ticker.Stop()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	last := ""
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if !h.socketSessionValid(ctx, claims) {
			cancel()
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(4401, "Sesión finalizada"), time.Now().Add(time.Second))
			return
		}
		feed, err := h.notificationFeed(ctx, claims.Subject, claims.Role)
		cancel()
		if err != nil {
			return
		}
		encoded, err := json.Marshal(feed)
		if err != nil {
			return
		}
		if string(encoded) != last {
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if conn.WriteMessage(websocket.TextMessage, encoded) != nil {
				return
			}
			last = string(encoded)
		}
		select {
		case <-done:
			return
		case <-ticker.C:
		case <-ping.C:
			if conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second)) != nil {
				return
			}
		}
	}
}
