GROUP ?= 239.69.11.44
PORT ?= 5004
SECONDS ?= 5
STATE ?= audiowatch_state.json

.PHONY: audiowatch


controller-local:
	python3 -m controller.main --group $(GROUP) --port $(PORT)

receiver-local:
	python3 -m receiver.main

latency-report:
	python3 -m tests.report_latency --seconds $(SECONDS)


# AudioWatch passive monitor
audiowatch-local:
	sudo python3 -m audiowatch.main --group $(GROUP) --capture lo --state-file $(STATE)

audiowatch:
	sudo python3 -m audiowatch.main --group $(GROUP) --state-file $(STATE)


# Name devices / set permissions
device-list:
	python3 -m audiowatch.devices --state-file $(STATE) list

device-trust:
	python3 -m audiowatch.devices --state-file $(STATE) trust $(DEVICE) --name "$(NAME)"

device-untrust:
	python3 -m audiowatch.devices --state-file $(STATE) untrust $(DEVICE)

device-forget:
	python3 -m audiowatch.devices --state-file $(STATE) forget $(DEVICE)
