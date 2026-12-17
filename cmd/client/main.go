package main

import (
	"Cryptography/algorithms"
	"Cryptography/internal/client"
	"Cryptography/internal/protocol"
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
)

type console struct {
	input *bufio.Scanner
	api   *client.Client
	token string
}

func (c *console) read(prompt string) (string, error) {
	fmt.Print(prompt)
	if c.input.Scan() {
		return c.input.Text(), nil
	}
	if err := c.input.Err(); err != nil {
		return "", err
	}
	return "", io.EOF
}

func (c *console) number(prompt string, defaultValue, min, max int) (int, error) {
	line, err := c.read(prompt)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(line) == "" && defaultValue >= min && defaultValue <= max {
		return defaultValue, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("введите число от %d до %d", min, max)
	}
	return n, nil
}

func (c *console) readKey(size int) ([]byte, error) {
	line, err := c.read(fmt.Sprintf("Ключ (%d шестнадцатеричных символов): ", 2*size))
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil || len(key) != size {
		return nil, fmt.Errorf("ключ должен содержать %d байт в шестнадцатеричной записи", size)
	}
	return key, nil
}

func (c *console) authenticate(ctx context.Context, login bool) error {
	name, err := c.read("Логин: ")
	if err != nil {
		return err
	}
	password, err := c.read("Пароль: ")
	if err != nil {
		return err
	}
	body, err := json.Marshal(protocol.Credentials{Login: strings.TrimSpace(name), Password: password})
	if err != nil {
		return err
	}
	endpoint := "/api/register"
	if login {
		endpoint = "/api/login"
	}
	response := <-c.api.Request(ctx, http.MethodPost, endpoint, "", "application/json", body)
	if response.Err != nil {
		return response.Err
	}
	if !login {
		fmt.Println("Пользователь зарегистрирован.")
		return nil
	}
	var session protocol.Session
	if err = json.Unmarshal(response.Data, &session); err != nil {
		return err
	}
	if session.Token == "" {
		return fmt.Errorf("сервер не вернул токен")
	}
	c.token = session.Token
	fmt.Println("Вход выполнен.")
	return nil
}

func (c *console) list(ctx context.Context) error {
	response := <-c.api.Request(ctx, http.MethodGet, "/api/files", c.token, "", nil)
	if response.Err != nil {
		return response.Err
	}
	var files []protocol.File
	if err := json.Unmarshal(response.Data, &files); err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Println("Файлов пока нет.")
	}
	for _, f := range files {
		fmt.Printf("%s  %s  %s  %d байт\n", f.ID, f.Name, f.Path, f.Size)
	}
	return nil
}

func (c *console) upload(ctx context.Context) error {
	source, err := c.read("Путь к исходному файлу: ")
	if err != nil {
		return err
	}
	file, err := os.Open(strings.TrimSpace(source))
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("укажите обычный файл")
	}
	plain, err := io.ReadAll(io.LimitReader(file, protocol.MaxFileSize+1))
	if err != nil {
		return err
	}
	if len(plain) > protocol.MaxFileSize {
		return fmt.Errorf("файл слишком большой")
	}

	a, err := c.number("Алгоритм (1 LOKI97, 2 MAGENTA): ", 0, 1, 2)
	if err != nil {
		return err
	}
	bits, err := c.number("Длина ключа (128, 192 или 256 бит): ", 0, 128, 256)
	if err != nil {
		return err
	}
	if bits != 128 && bits != 192 && bits != 256 {
		return fmt.Errorf("выберите 128, 192 или 256 бит")
	}
	key, err := c.readKey(bits / 8)
	if err != nil {
		return err
	}
	mode, err := c.number("Режим (0 ECB, 1 CBC, 2 PCBC, 3 CFB, 4 OFB, 5 CTR, 6 Random Delta) [1]: ", 1, 0, 6)
	if err != nil {
		return err
	}
	pad, err := c.number("Набивка (0 Zeros, 1 ANSI X.923, 2 PKCS7, 3 ISO 10126) [2]: ", 2, 0, 3)
	if err != nil {
		return err
	}
	encrypted, err := algorithms.SealFileData(plain, key, algorithms.Algorithm(a), algorithms.CipherMode(mode), algorithms.PaddingMode(pad))
	if err != nil {
		return err
	}
	if len(encrypted) > protocol.MaxFileSize {
		return fmt.Errorf("зашифрованный файл превышает 32 МиБ")
	}
	endpoint := "/api/files?" + url.Values{"name": {filepath.Base(info.Name())}}.Encode()
	response := <-c.api.Request(ctx, http.MethodPost, endpoint, c.token, "application/octet-stream", encrypted)
	if response.Err != nil {
		return response.Err
	}
	var saved protocol.File
	if err = json.Unmarshal(response.Data, &saved); err != nil {
		return err
	}
	fmt.Printf("Загружен файл %s, ID %s, %d байт.\n", saved.Name, saved.ID, saved.Size)
	return nil
}

func (c *console) manageFile(ctx context.Context, remove bool) error {
	id, err := c.read("ID файла: ")
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("неверный ID файла")
	}
	method := http.MethodGet
	if remove {
		method = http.MethodDelete
	}
	response := <-c.api.Request(ctx, method, "/api/files/"+strings.ToLower(id), c.token, "", nil)
	if response.Err != nil {
		return response.Err
	}
	if remove {
		fmt.Println("Файл удалён.")
		return nil
	}

	info, err := algorithms.InspectFile(response.Data)
	if err != nil {
		return err
	}
	fmt.Printf("%s, %s, %s, %d байт.\n", info.Algorithm, info.Mode, info.Padding, info.Length)
	key, err := c.readKey(info.KeySize)
	if err != nil {
		return err
	}
	plain, err := algorithms.OpenFileData(response.Data, key)
	if err != nil {
		return err
	}
	target, err := c.read("Путь для сохранения: ")
	if err != nil {
		return err
	}
	if err = algorithms.WriteNewFile(strings.TrimSpace(target), plain); err != nil {
		return err
	}
	fmt.Println("Файл сохранён.")
	return nil
}

func (c *console) run(ctx context.Context) error {
	for ctx.Err() == nil {
		fmt.Println("\n1. Регистрация\n2. Авторизация\n3. Просмотр списка файлов\n4. Загрузка файла\n5. Скачивание файла\n6. Удаление файла\n7. Выход из аккаунта\n0. Завершение работы")
		choice, err := c.number("Выберите действие: ", -1, 0, 7)
		if err == nil {
			if choice >= 3 && choice <= 6 && c.token == "" {
				fmt.Println("Сначала войдите в аккаунт.")
				continue
			}
			switch choice {
			case 0:
				return nil
			case 1, 2:
				err = c.authenticate(ctx, choice == 2)
			case 3:
				err = c.list(ctx)
			case 4:
				err = c.upload(ctx)
			case 5, 6:
				err = c.manageFile(ctx, choice == 6)
			case 7:
				c.token = ""
				fmt.Println("Вы вышли из аккаунта.")
			}
		}
		if err == io.EOF {
			return nil
		}
		if c.input.Err() != nil {
			return c.input.Err()
		}
		if err != nil {
			fmt.Println("Ошибка:", err)
		}
	}
	return nil
}

func main() {
	address := flag.String("server", "http://127.0.0.1:8080", "адрес сервера")
	flag.Parse()
	api, err := client.New(*address)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c := &console{input: bufio.NewScanner(os.Stdin), api: api}
	if err = c.run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}
