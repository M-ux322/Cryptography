package server

import (
	"Cryptography/algorithms"
	"Cryptography/internal/auth"
	"Cryptography/internal/protocol"
	"Cryptography/internal/storage"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Server struct {
	auth  *auth.Service
	files *storage.Store
}

func New(root *os.Root) (http.Handler, error) {
	accounts, err := auth.New(root)
	if err != nil {
		return nil, err
	}
	files, err := storage.New(root)
	if err != nil {
		return nil, err
	}
	s := &Server{auth: accounts, files: files}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/register", s.register)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("GET /api/files", s.authorize(s.list))
	mux.HandleFunc("POST /api/files", s.authorize(s.upload))
	mux.HandleFunc("GET /api/files/{id}", s.authorize(s.download))
	mux.HandleFunc("DELETE /api/files/{id}", s.authorize(s.remove))
	return mux, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Print(err)
	}
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, protocol.Error{Message: message})
}

func internalError(w http.ResponseWriter, err error) {
	log.Print(err)
	fail(w, http.StatusInternalServerError, "ошибка сервера")
}

func credentials(w http.ResponseWriter, r *http.Request) (protocol.Credentials, bool) {
	var c protocol.Credentials
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, http.StatusBadRequest, "некорректный JSON")
		return c, false
	}
	return c, true
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	c, ok := credentials(w, r)
	if !ok {
		return
	}
	switch err := s.auth.Register(c); {
	case err == nil:
		w.WriteHeader(http.StatusCreated)
	case errors.Is(err, auth.ErrDuplicate):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, auth.ErrInput):
		fail(w, http.StatusBadRequest, err.Error())
	default:
		internalError(w, err)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	c, ok := credentials(w, r)
	if !ok {
		return
	}
	token, err := s.auth.Login(c)
	if errors.Is(err, auth.ErrCredentials) {
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.Session{Token: token})
}

func (s *Server) authorize(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok {
			if user, valid := s.auth.User(token); valid {
				next(w, r, user)
				return
			}
		}
		fail(w, http.StatusUnauthorized, "требуется авторизация")
	}
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, user string) {
	files, err := s.files.List(user)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request, user string) {
	name := r.URL.Query().Get("name")
	if name == "" || len(name) > 255 || !utf8.ValidString(name) || strings.ContainsAny(name, "/\\") || strings.ContainsFunc(name, unicode.IsControl) {
		fail(w, http.StatusBadRequest, "некорректное имя файла")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, protocol.MaxFileSize))
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		fail(w, http.StatusRequestEntityTooLarge, "файл слишком большой")
		return
	}
	if err != nil {
		fail(w, http.StatusBadRequest, "не удалось прочитать файл")
		return
	}
	if _, err = algorithms.InspectFile(data); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	file, err := s.files.Add(user, name, data)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, file)
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, user string) {
	file, err := s.files.Open(user, r.PathValue("id"))
	if errors.Is(err, os.ErrNotExist) {
		fail(w, http.StatusNotFound, "файл не найден")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "data.enc", info.ModTime(), file)
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request, user string) {
	err := s.files.Delete(user, r.PathValue("id"))
	if errors.Is(err, os.ErrNotExist) {
		fail(w, http.StatusNotFound, "файл не найден")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
