# How to Run

### **Install dependencies**

```
pip install -r requirements.txt
```

### **Start the server**

```
python server.py
```

The server will create `chat.db` automatically.

---

# ✅ Running the Clients

### **Open two terminals (one per user)**

**Terminal 1:**

```
python client.py
```

Enter:

```
Enter your username: alice
Enter peer username: bob
```

**Terminal 2:**

```
python client.py
```

Enter:

```
Enter your username: bob
Enter peer username: alice
```

---

# ✅ Chatting

Inside each client:

* **Send message**

```
1
```

* **Receive messages**

```
2
```

* **Quit**

```
q
```

---

# ✅ Notes

* Identity key is generated once and saved locally.
* Ephemeral key updates automatically.
* Server cannot read any messages.

---