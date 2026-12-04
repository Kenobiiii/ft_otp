VENV = .venv

all: $(VENV)
	chmod +x ft_otp

$(VENV): requirements.txt
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -r requirements.txt
	touch $(VENV)

clean:
	rm -f ft_otp.key .master.key

fclean: clean
	rm -rf $(VENV) __pycache__

re: fclean all

.PHONY: all clean fclean re
