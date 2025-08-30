# 泛微e-cology jqueryFileTree.jsp接口存在敏感信息泄露 

参数：

```
options:
  -h, --help            show this help message and exit
  -u URL, --url URL     请输入待检测的URL
  -f FILE, --file FILE  请输入一行一个URL的文件地址
  -c CONTENT, --content CONTENT
                        输入任意值将输出泄露的敏感数据
```

举例：

```
单个检测：
python '.\e-cology.py' -u URL
批量检测：
python '.\e-cology.py' -f urls.txt
查看敏感数据：
python '.\e-cology.py' -u URL -c 1（任意值）
```

