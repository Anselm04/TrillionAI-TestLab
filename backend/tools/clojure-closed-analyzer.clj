(require '[clojure.tools.reader :as reader]
         '[clojure.tools.reader.reader-types :as rt]
         '[clojure.tools.analyzer.jvm :as analyzer]
         '[clojure.tools.analyzer.ast :as ast]
         '[clojure.string :as str])
(try
  (let [input (rt/indexing-push-back-reader (slurp "fixture.clj"))
        form (binding [reader/*read-eval* false] (reader/read {:eof ::eof} input))
        end (binding [reader/*read-eval* false] (reader/read {:eof ::eof} input))]
    (when-not (and (= end ::eof) (seq? form) (= 'fn (first form))) (throw (ex-info "outside form" {})))
    (let [tree (analyzer/analyze form)]
      (println "BEGIN")
      (doseq [n (ast/nodes tree)]
        (let [op (:op n) e (:env n) loc (select-keys e [:line :column :end-line :end-column])
              emit (fn [kind name stamp tag]
                     (when-not (every? integer? (map loc [:line :column :end-line :end-column])) (throw (ex-info "location" {})))
                     (println (str/join "\t" [kind name stamp tag (:line loc) (:column loc) (:end-line loc) (:end-column loc)])))]
          (case op
            :binding (emit (if (= :arg (:local n)) "PARAM" "LOCAL") (str (:form n)) (str (:name n)) (str (:tag n)))
            :local (emit "REF" (str (:form n)) (str (:name n)) (str (:tag n)))
            :static-call (do (when-not (= clojure.lang.Numbers (:class n)) (throw (ex-info "foreign class" {})))
                             (emit "OP" (str (:method n)) "-" (str (:tag n))))
            :fn-method (emit "METHOD" "fn" "-" (str (:tag n)))
            nil)))
      (println "END")))
  (catch clojure.lang.ExceptionInfo e
    (let [d (ex-data e) v (:var d)]
      (if (and v (= (.getMessage e) (str "Could not resolve var: " v)) (every? integer? (map d [:line :column :end-line :end-column])))
        (println (str/join "\t" ["REJECTED" v (:line d) (:column d) (:end-line d) (:end-column d)]))
        (do (println "UNCONFIRMED") (System/exit 1)))))
  (catch Exception _ (println "UNCONFIRMED") (System/exit 1)))
